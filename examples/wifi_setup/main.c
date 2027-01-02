// A new device asks for its Wi-Fi: it opens a network of its own with a page to choose the home network, tries to join
// it, tells on the page how it went, and keeps name and password in the flash. Access point, DHCP, DNS, HTTP and
// TCP/IP run in the Wi-Fi chip. Commands on USB: i = state, f = forget the home network.
#include <stdio.h>
#include <string.h>
#include "cyw/program.h"
#include "cyw_ap.h"
#include "cyw_http.h"
#include "pico/cyw43_arch.h"
#include "pico/stdlib.h"
#include "pico/unique_id.h"
#include "cyw_store.h"

// Of the setup network. It protects the home password on the air, so change it, best for each device
#define SETUP_PASSWORD "pico-setup"
#define BOARD          "192.168.4.1"  // the address the library uses without cyw_net_ap_address()

enum { JOIN_MS = 30000, STAY_MS = 60000 };  // the setup network stays open so long after joining
enum { MAX_NETWORKS = 20 };

static cyw_store_wifi_t home;  // in the flash, not encrypted: whoever has the board can read it
static char state[200] = "{\"state\":\"new\"}";  // for the page
static bool setup, wanted, joined;
static absolute_time_t setup_ends;

// ---- Scan ---------------------------------------------------------------------------------------

typedef struct {
    uint8_t bytes;
    char name[32];
    int16_t rssi;
    bool open;
} network_t;
static network_t networks[MAX_NETWORKS];
static volatile int network_count;

// In the interrupt of the driver. An access point is heard several times, and a network can have several
static int found(void *arg, const cyw43_ev_scan_result_t *r) {
    if (!r || !r->ssid_len || r->ssid_len > 32)
        return 0;
    int i = 0;
    while (i < network_count && (networks[i].bytes != r->ssid_len || memcmp(networks[i].name, r->ssid, r->ssid_len)))
        i++;
    if (i == MAX_NETWORKS || (i < network_count && networks[i].rssi >= r->rssi))
        return 0;
    networks[i].bytes = r->ssid_len;
    memcpy(networks[i].name, r->ssid, r->ssid_len);
    networks[i].rssi = r->rssi;
    networks[i].open = !r->auth_mode;
    if (i == network_count)
        network_count = i + 1;
    return 0;
}

static bool scan(void) {
    cyw43_wifi_scan_options_t all = {0};
    network_count = 0;
    if (cyw43_wifi_scan(&cyw43_state, &all, NULL, found))
        return false;
    absolute_time_t late = make_timeout_time_ms(10000);
    while (cyw43_wifi_scan_active(&cyw43_state)) {
        if (time_reached(late))
            return false;
        sleep_ms(10);
    }
    return true;
}

// ---- Pages --------------------------------------------------------------------------------------

static const char page[] =
    "<!doctype html><meta charset=utf-8><meta name=viewport content='width=device-width'><title>Wi-Fi setup</title>"
    "<style>body{font:1.1em sans-serif;margin:2em;max-width:24em}"
    "input,select,button{font:inherit;width:100%;box-sizing:border-box;margin:.3em 0 1em;padding:.4em}</style>"
    "<h1>Wi-Fi setup</h1><form id=f><label>Network<select id=n><option value=''>searching...</select></label>"
    "<label>or its name<input name=name id=t maxlength=32 required></label>"
    "<label>Password<input name=password type=password maxlength=64></label><button>Join</button></form><p id=s></p>"
    "<script>"
    "wait=ms=>new Promise(r=>setTimeout(r,ms));"
    "get=async u=>{for(;;)try{return await(await fetch(u)).json()}catch(e){await wait(1000)}};"
    "n.onchange=()=>t.value=n.value;"
    "list=async()=>{let l=await get('/networks');n.innerHTML='';n.add(new Option('choose',''));"
    "for(let x of l)n.add(new Option(x.name+(x.open?' (open)':''),x.name))};"
    "f.onsubmit=async e=>{e.preventDefault();s.textContent='Joining...';"
    "try{await fetch('/join',{method:'POST',body:new URLSearchParams(new FormData(f))})}catch(e){}"
    "let r;do{await wait(1000);r=await get('/state')}while(r.state=='joining');"
    "s.textContent=r.state=='joined'?'Joined. The address there is '+r.ip+'. This network closes in a minute.':"
    "'Not joined: '+(r.why||'please try again')};"
    "list()"
    "</script>";

static void get_page(int fd, const http_head_t *request) {
    http_reply_text(fd, 200, "text/html", page);
}

static void get_state(int fd, const http_head_t *request) {
    http_reply_text(fd, 200, "application/json", state);
}

// Anybody can choose a name for a network, so it may have every byte
static size_t json_name(char *to, size_t size, const network_t *n) {
    size_t at = 0;
    for (int i = 0; i < n->bytes; i++) {
        unsigned char c = n->name[i];
        at += snprintf(to + at, size - at, c < ' ' || c == '"' || c == '\\' ? "\\u%04x" : "%c", c);
    }
    return at;
}

static void get_networks(int fd, const http_head_t *request) {
    static char text[MAX_NETWORKS * (32 * 6 + 32) + 3];  // a name can need 6 characters for each byte
    if (!scan()) {
        http_reply(fd, 503, NULL, 0, NULL);
        return;
    }
    size_t at = 0;
    text[at++] = '[';
    for (int i = 0; i < network_count; i++) {
        at += snprintf(text + at, sizeof text - at, "%s{\"name\":\"", i ? "," : "");
        at += json_name(text + at, sizeof text - at, &networks[i]);
        at += snprintf(text + at, sizeof text - at, "\",\"open\":%d}", networks[i].open);
    }
    strcpy(text + at, "]");
    http_reply_text(fd, 200, "application/json", text);
}

static void post_join(int fd, const http_head_t *request) {
    static char form[400];
    cyw_store_wifi_t s = {0};
    bool good = setup && http_recv_all(fd, form, sizeof form) >= 0 &&
                http_form_value(form, "name", s.name, sizeof s.name) > 0 &&
                http_form_value(form, "password", s.password, sizeof s.password) >= 0;
    memset(form, 0, sizeof form);
    if (good) {
        home = s;
        wanted = true;  // after the reply, as it takes a while
        strcpy(state, "{\"state\":\"joining\"}");
    }
    memset(&s, 0, sizeof s);
    http_reply(fd, good ? 204 : 400, NULL, 0, NULL);
}

// Phones ask for a page they know, to see if there is internet. Something else than its usual content tells them that
// there is a page to log in
static void get_other(int fd, const http_head_t *request) {
    http_reply(fd, 302, NULL, 0, "Location: http://" BOARD "/\r\nCache-Control: no-store\r\n");
}

static const http_route_t routes[] = {
    {"GET", "/", get_page},         {"GET", "/state", get_state}, {"GET", "/networks", get_networks},
    {"POST", "/join", post_join},   {"GET", "/*", get_other},
};

// ---- Networks -----------------------------------------------------------------------------------

static bool stored(void) {
    return cyw_store_get(CYW_STORE_WIFI, 1, &home, sizeof home) == sizeof home && !home.name[sizeof home.name - 1] &&
           !home.password[sizeof home.password - 1];
}

static bool join_home(void) {
    cyw_net_info_t info;
    char ip[INET_ADDRSTRLEN];
    joined = !cyw_net_join(home.name, home.password, JOIN_MS) && !cyw_net_info(&info);
    if (!joined) {
        const char *why = errno == EACCES      ? "wrong password"
                          : errno == EINVAL    ? "a password has 8 to 63 characters, a key 64 hexadecimal digits"
                          : errno == ENOENT    ? "the network is not there"
                          : errno == ETIMEDOUT ? "no answer in time, perhaps the password is wrong"
                                               : strerror(errno);
        snprintf(state, sizeof state, "{\"state\":\"failed\",\"why\":\"%s\"}", why);
        printf("not joined: %s\n", why);
        cyw_net_leave();  // else the chip goes on trying, on other channels
        return false;
    }
    inet_ntop(AF_INET, &info.ip, ip, sizeof ip);
    snprintf(state, sizeof state, "{\"state\":\"joined\",\"ip\":\"%s\"}", ip);
    printf("joined, http://%s/state\n", ip);
    return true;
}

static void open_setup(void) {
    char id[2 * PICO_UNIQUE_BOARD_ID_SIZE_BYTES + 1], name[33];
    pico_get_unique_board_id_string(id, sizeof id);
    snprintf(name, sizeof name, "Pico setup %s", id + strlen(id) - 4);
    cyw_net_ap_portal(true);
    setup = !cyw_net_ap(name, SETUP_PASSWORD, 0);
    setup_ends = at_the_end_of_time;
    if (setup)
        printf("join the network \"%s\" and open http://" BOARD "/\n", name);
    else
        printf("no setup network: %s\n", strerror(errno));
}

static void close_setup(void) {
    setup = false;
    if (cyw_net_ap_stop())
        printf("the setup network did not close: %s\n", strerror(errno));
}

static void command(int c) {
    if (c == 'i')
        printf("%s\n", state);
    if (c != 'f')
        return;
    printf(cyw_store_set(CYW_STORE_WIFI, 1, NULL, 0) ? "flash error\n" : "forgotten\n");
    memset(&home, 0, sizeof home);
    strcpy(state, "{\"state\":\"new\"}");
    cyw_net_leave();
    joined = false;
    open_setup();
}

int main(void) {
    stdio_init_all();
    int e = cyw_net_start();
    if (e)
        panic("cyw_net_start: %s", cyw_strerror(e));
    int server = http_listen(80);
    if (server < 0 || cyw_nonblock(server, true))
        panic("http_listen: %s", strerror(errno));
    if (!stored() || !join_home())
        open_setup();
    for (;;) {
        command(getchar_timeout_us(0));
        if (http_serve(server, routes, count_of(routes)) && errno != EAGAIN)
            printf("server: %s\n", strerror(errno));
        if (wanted) {
            wanted = false;
            if (join_home()) {
                if (cyw_store_set(CYW_STORE_WIFI, 1, &home, sizeof home))
                    printf("flash error\n");
                setup_ends = make_timeout_time_ms(STAY_MS);
            }
        }
        if (setup && time_reached(setup_ends))
            close_setup();
    }
}
