#include "mdns_ops.h"
#include "cyw_mdns.h"
#include "ops.h"

// name
static void do_host(char **a, int n) {
    ops_result(mdns_host(a[0]));
}

static void do_name(char **a, int n) {
    char name[MDNS_NAME_MAX + 1];
    if (mdns_host_name(name))
        ops_errno("");
    else
        ops_ok("name=%s", name);
}

// name type port [text [text]]
static void do_add(char **a, int n) {
    ops_result(mdns_add(a[0], a[1], ops_number(a[2]), n > 3 ? a[3] : NULL, n > 4 ? a[4] : NULL, NULL));
}

// service [text [text]]
static void do_change(char **a, int n) {
    ops_result(mdns_change(ops_number(a[0]), n > 1 ? a[1] : NULL, n > 2 ? a[2] : NULL, NULL));
}

static void do_remove(char **a, int n) {
    ops_result(mdns_remove(ops_number(a[0])));
}

static const command_t commands[] = {
    {"host", 1, do_host},
    {"name", 0, do_name},
    {"add", 3, do_add},
    {"change", 1, do_change},
    {"remove", 1, do_remove},
    {NULL, 0, NULL},
};

void mdns_command(char **word, int count) {
    ops_choose(commands, word, count);
}
