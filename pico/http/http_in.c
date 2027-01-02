// SPDX-License-Identifier: MIT
#include "http_in.h"
#include <string.h>
#include "http_config.h"

enum { INTERIM_MAX = 8, EXTRA_MAX = 512 };

enum {
    // First line
    START,
    EMPTY_LF,
    METHOD,
    TARGET,
    SCHEME,
    AUTHORITY,
    PATH,
    PERCENT,
    PERCENT_LOW,
    QUERY,
    VERSION,
    STATUS,
    REASON,
    LINE_LF,
    // Headers
    NAME_START,
    NAME,
    VALUE_START,
    VALUE,
    VALUE_LF,
    HEAD_LF,
    // Body
    TO_END,
    LENGTH,
    CHUNK,
    SIZE,  // the first digit of the length of a chunk
    SIZE_MORE,
    EXTENSION,
    SIZE_LF,
    CHUNK_CR,
    CHUNK_LF,
    TRAILER,  // start of a line after the last chunk
    TRAILER_TEXT,
    TRAILER_LF,
    LAST_LF,
};

// Both lists have at most 8 entries: http_in_t.match has a bit for each
#ifdef CYW_NET_HTTP_GZIP
enum { CONTENT_LENGTH, TRANSFER_ENCODING, HOST, CONNECTION, EXPECT, CONTENT_ENCODING, NAMES };
enum { CLOSE, CHUNKED, CONTINUE, GZIP, X_GZIP, DEFLATE, IDENTITY, WORDS };
#else
enum { CONTENT_LENGTH, TRANSFER_ENCODING, HOST, CONNECTION, EXPECT, NAMES };
enum { CLOSE, CHUNKED, CONTINUE, WORDS };
#endif

static const char *const names[NAMES] = {
    "content-length", "transfer-encoding", "host", "connection", "expect",
#ifdef CYW_NET_HTTP_GZIP
    "content-encoding",
#endif
};

static const char *const words[WORDS] = {
    "close", "chunked", "100-continue",
#ifdef CYW_NET_HTTP_GZIP
    "gzip", "x-gzip", "deflate", "identity",
#endif
};

static char lower(char c) {
    return c >= 'A' && c <= 'Z' ? c + 32 : c;
}

static bool is_digit(char c) {
    return c >= '0' && c <= '9';
}

static int hex(char c) {
    c = lower(c);
    return is_digit(c) ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : -1;
}

static bool is_control(char c) {  // a tab is allowed
    return ((uint8_t)c < ' ' && c != '\t') || c == 127;
}

bool http_is_token(char c) {
    return is_digit(c) || (lower(c) >= 'a' && lower(c) <= 'z') ||
           (c && strchr("!#$%&'*+-.^_`|~", c));
}

// ---- Known names and words, compared while they arrive ------------------------------------------

static void match_start(http_in_t *in) {
    in->match = 0xff;
    in->index = 0;
}

static void match_next(http_in_t *in, const char *const list[], int count, char c) {
    for (int i = 0; i < count; i++)
        if (in->match >> i & 1 && list[i][in->index] != lower(c))
            in->match &= ~(1 << i);
    in->match &= (1 << count) - 1;  // from here on `index` is inside of all that are left
    in->index++;
}

static int matched(const http_in_t *in, const char *const list[], int count) {  // count = none
    int i = 0;
    while (i < count && !(in->index && in->match >> i & 1 && !list[i][in->index]))
        i++;
    return i;
}

// ---- Head ---------------------------------------------------------------------------------------

// At most once for each byte that comes in: there may be no gap between `out` and `in`
static void put(http_in_t *in, http_ring_t *r, char c) {
    if (in->mute)
        return;
    r->data[r->out++ & (r->size - 1)] = c;
    in->head_out++;
}

static bool climbs(const http_in_t *in) {  // the part of the path that ends here is "." or ".."
    return in->dots == 1 || in->dots == 2;
}

static int path_next(http_in_t *in, http_ring_t *r, char c) {
    enum { OTHER = 3 };

    if (c == '/') {
        if (climbs(in))
            return -400;
        in->dots = 0;
    } else {
        in->dots = c == '.' && in->dots < OTHER ? in->dots + 1 : OTHER;
    }
    put(in, r, c);
    return PATH;
}

static int after_target(http_in_t *in) {
    in->index = 0;
    return VERSION;
}

static int path_end(http_in_t *in, http_ring_t *r, char c) {
    if (climbs(in))
        return -400;
    put(in, r, 0);
    return c == '?' ? QUERY : after_target(in);
}

static int first_line(http_in_t *in, char c, http_ring_t *r) {
    static const char scheme[] = "http://", version[] = "HTTP/1.";
    if (is_control(c) && c != '\r' && c != '\n')
        return -400;
    switch (in->state) {
    case START:
        in->index = 0;
        if (in->kind != HTTP_REQUEST) {
            in->state = VERSION;
            return first_line(in, c, r);
        }
        if (c == '\r')  // some clients send an empty line after a body. With more of them the time limit would never end
            return in->empty ? -400 : EMPTY_LF;
        in->head = true;
        // fall through
    case METHOD:
        if (c == ' ' && in->index) {
            in->head &= in->index == 4;
            put(in, r, 0);
            return TARGET;
        }
        if (!http_is_token(c))
            return -400;
        if (in->index < 4)
            in->head &= c == "HEAD"[in->index];
        in->index += in->index < 5;
        put(in, r, c);
        return METHOD;
    case EMPTY_LF:
        in->head_in = 0;
        in->empty = true;
        return c == '\n' ? START : -400;
    case TARGET:
        in->index = in->dots = 0;
        if (c == '/')
            return path_next(in, r, c);
        // fall through
    case SCHEME:  // the form for proxies, which servers must understand too
        if (lower(c) != scheme[in->index])
            return -400;
        if (++in->index < sizeof scheme - 1)
            return SCHEME;
        path_next(in, r, '/');  // may be missing in the URL
        return AUTHORITY;
    case AUTHORITY:
        if (c == '/')
            return PATH;
        if (c == '?' || c == ' ')
            return path_end(in, r, c);
        return c == '\r' || c == '\n' || c == '#' ? -400 : AUTHORITY;
    case PATH:
        if (c == '?' || c == ' ')
            return path_end(in, r, c);
        if (c == '%')
            return PERCENT;
        return c == '\r' || c == '\n' || c == '\t' || c == '#' ? -400 : path_next(in, r, c);
    case PERCENT:
        in->byte = hex(c);
        return hex(c) < 0 ? -400 : PERCENT_LOW;
    case PERCENT_LOW:
        if (hex(c) < 0 || !(in->byte | hex(c)))
            return -400;
        return path_next(in, r, in->byte << 4 | hex(c));
    case QUERY:
        if (c == ' ')
            return after_target(in);
        if (c == '\r' || c == '\n' || c == '\t' || c == '#')
            return -400;
        put(in, r, c);
        return QUERY;
    case VERSION:
        if (in->index < sizeof version - 1) {
            if (c != version[in->index])
                return in->index == 5 && is_digit(c) ? -505 : -400;
        } else if (in->index == sizeof version - 1) {
            if (!is_digit(c))
                return -400;
            in->http11 = c != '0';
        } else {
            in->index = 0;
            return in->kind == HTTP_REQUEST ? c == '\r' ? LINE_LF : -400 : c == ' ' ? STATUS : -400;
        }
        in->index++;
        return VERSION;
    case STATUS:
        if (in->index == 3) {
            in->mute |= in->status < 200;  // only the headers of the real reply matter
            return in->status < 100 ? -400 : c == ' ' ? REASON : c == '\r' ? LINE_LF : -400;
        }
        if (!is_digit(c))
            return -400;
        in->status = in->status * 10 + c - '0';
        in->index++;
        return STATUS;
    case REASON:
        return c == '\r' ? LINE_LF : c == '\n' ? -400 : REASON;
    default:  // LINE_LF
        if (in->kind == HTTP_REQUEST)
            put(in, r, 0);  // ends the query, also if there is none
        return c == '\n' ? NAME_START : -400;
    }
}

static int name_end(http_in_t *in) {
    in->name = matched(in, names, NAMES);
    bool once = in->name <= HOST;
    if (once && in->seen >> in->name & 1)
        return -400;
    if (in->name < NAMES)
        in->seen |= 1 << in->name;
    in->spaces = 0;
    match_start(in);
    return VALUE_START;
}

static void word_end(http_in_t *in) {  // in "Connection"
    in->close |= matched(in, words, WORDS) == CLOSE;
    match_start(in);
}

static int value_next(http_in_t *in, char c) {  // 0 or an end
    switch (in->name) {
    case CONTENT_LENGTH:
        if (!is_digit(c) || in->spaces)
            return -400;
        if (in->length > (INT32_MAX - (c - '0')) / 10)
            return -413;
        in->length = in->length * 10 + c - '0';
        return 0;
    case CONNECTION:
        if (in->spaces || c == ',')
            word_end(in);
        if (c != ',')
            match_next(in, words, WORDS, c);
        return 0;
    default:  // one word, or nothing of interest
        if (in->spaces)
            in->match = 0;
        match_next(in, words, WORDS, c);
        return 0;
    }
}

static int value_end(http_in_t *in) {
    int word = matched(in, words, WORDS);
    switch (in->name) {
    case CONTENT_LENGTH:
        return in->state == VALUE_START ? -400 : VALUE_LF;  // no digits
    case TRANSFER_ENCODING:
        in->chunked = word == CHUNKED;
        return in->chunked ? VALUE_LF : -501;
    case CONNECTION:
        word_end(in);
        return VALUE_LF;
    case EXPECT:
        in->expects = word == CONTINUE;
        return in->expects ? VALUE_LF : -417;
#ifdef CYW_NET_HTTP_GZIP
    case CONTENT_ENCODING: {
        static const uint8_t codings[WORDS + 1] = {[GZIP] = HTTP_CODING_GZIP,       [X_GZIP] = HTTP_CODING_GZIP,
                                                   [DEFLATE] = HTTP_CODING_DEFLATE, [IDENTITY] = HTTP_CODING_NONE,
                                                   [CLOSE] = HTTP_CODING_OTHER,     [CHUNKED] = HTTP_CODING_OTHER,
                                                   [CONTINUE] = HTTP_CODING_OTHER,  [WORDS] = HTTP_CODING_OTHER};
        in->coding = in->coding ? HTTP_CODING_OTHER : codings[word];  // a second such header packs it once more
        return VALUE_LF;
    }
#endif
    default:
        return VALUE_LF;
    }
}

static void expect_head(http_in_t *in) {
    *in = (http_in_t){.kind = in->kind, .interim = in->interim, .state = START};
}

// How long the body is. What two servers could understand differently is refused
static int head_end(http_in_t *in, http_ring_t *r) {
    bool has_length = in->seen >> CONTENT_LENGTH & 1;
    bool request = in->kind == HTTP_REQUEST;
    if (in->chunked && (has_length || !in->http11))
        return -400;
    if (request && in->http11 && !(in->seen >> HOST & 1))
        return -400;
    if (!request && in->status < 200) {
        if (in->status == 101 || ++in->interim > INTERIM_MAX)
            return -400;
        expect_head(in);
        return START;
    }
    put(in, r, 0);
    in->phase = HTTP_IN_BODY;
    in->left = in->length;
    bool none = in->kind == HTTP_REPLY_TO_HEAD || in->status == 204 || in->status == 304;
    if (none || (has_length && !in->length) || (request && !has_length && !in->chunked))
        in->phase = HTTP_IN_DONE;
    if (!has_length && in->phase == HTTP_IN_BODY)
        in->length = -1;
    return in->chunked ? SIZE : has_length ? LENGTH : TO_END;
}

static int header(http_in_t *in, char c, http_ring_t *r) {
    switch (in->state) {
    case NAME_START:
        if (c == '\r')
            return HEAD_LF;
        match_start(in);
        // fall through
    case NAME:
        if (c == ':' && in->index) {
            put(in, r, 0);
            return name_end(in);
        }
        if (!http_is_token(c))  // also a space before the colon or at the start of the line
            return -400;
        if (in->index < 255)
            match_next(in, names, NAMES, c);
        put(in, r, c);
        return NAME;
    case VALUE_START:
    case VALUE:
        if (c == '\r') {
            if (!in->mute) {
                r->out -= in->spaces;
                in->head_out -= in->spaces;
            }
            return value_end(in);
        }
        if (c == ' ' || c == '\t') {
            if (in->state == VALUE) {
                put(in, r, c);
                in->spaces++;
            }
            return in->state;
        }
        if (is_control(c))
            return -400;
        int end = value_next(in, c);
        if (end)
            return end;
        in->spaces = 0;
        put(in, r, c);
        return VALUE;
    case VALUE_LF:
        put(in, r, 0);
        return c == '\n' ? NAME_START : -400;
    default:  // HEAD_LF
        return c == '\n' ? head_end(in, r) : -400;
    }
}

static int head_next(http_in_t *in, char c, http_ring_t *r) {
    bool first = in->state <= LINE_LF;
    in->head_in++;
    int next = first ? first_line(in, c, r) : header(in, c, r);
    // At the last byte and not at the next one, for which a ring of this size has no room
    bool too_long = next >= 0 && in->phase == HTTP_IN_HEAD && in->head_in == HTTP_HEAD_MAX;
    return !too_long ? next : first ? -414 : -431;
}

// ---- Body ---------------------------------------------------------------------------------------

static int in_ignored(char c, int same, int lf) {  // the next state in a text nobody reads
    return c == '\r' ? lf : is_control(c) ? -400 : same;
}

static int around_chunk(http_in_t *in, char c) {
    switch (in->state) {
    case SIZE:
    case SIZE_MORE:
        if (hex(c) >= 0) {
            if (in->left >> 27)  // 2 GB or more
                return -413;
            in->left = in->left << 4 | hex(c);
            return SIZE_MORE;
        }
        return in->state == SIZE ? -400 : c == '\r' ? SIZE_LF : c == ';' ? EXTENSION : -400;
    case EXTENSION:
        return in_ignored(c, EXTENSION, SIZE_LF);
    case SIZE_LF:
        in->extra = 0;
        return c != '\n' ? -400 : in->left ? CHUNK : TRAILER;
    case CHUNK_CR:
        return c == '\r' ? CHUNK_LF : -400;
    case CHUNK_LF:
        return c == '\n' ? SIZE : -400;
    case TRAILER:
        return in_ignored(c, TRAILER_TEXT, LAST_LF);
    case TRAILER_TEXT:
        return in_ignored(c, TRAILER_TEXT, TRAILER_LF);
    case TRAILER_LF:
        return c == '\n' ? TRAILER : -400;
    default:  // LAST_LF
        if (c != '\n')
            return -400;
        in->phase = HTTP_IN_DONE;
        return LAST_LF;
    }
}

static uint32_t smaller(uint32_t a, uint32_t b) {
    return a < b ? a : b;
}

static void take_data(http_in_t *in, http_ring_t *r) {
    uint32_t from = r->in & (r->size - 1), to = r->out & (r->size - 1);
    uint32_t n =
        smaller(r->end - r->in, r->size - (from > to ? from : to));  // without a turn of the ring
    if (in->state != TO_END) {
        n = smaller(n, in->left);
        in->left -= n;
        if (!in->left && in->state == LENGTH)
            in->phase = HTTP_IN_DONE;
        else if (!in->left)
            in->state = CHUNK_CR;
    }
    r->in += n;
    if (in->mute)
        return;
    if (from != to)
        memmove(r->data + to, r->data + from, n);
    r->out += n;
}

// ---- Both ---------------------------------------------------------------------------------------

void http_in_start(http_in_t *in, int kind) {
    in->kind = kind;
    in->interim = 0;
    expect_head(in);
}

void http_in(http_in_t *in, http_ring_t *r) {
    while (r->in != r->end && (in->phase == HTTP_IN_HEAD || in->phase == HTTP_IN_BODY)) {
        if (in->phase == HTTP_IN_BODY && in->state <= CHUNK) {
            take_data(in, r);
            continue;
        }
        char c = r->data[r->in++ & (r->size - 1)];
        int next = in->phase == HTTP_IN_HEAD ? head_next(in, c, r)
                   : ++in->extra > EXTRA_MAX ? -400
                                             : around_chunk(in, c);
        if (next < 0) {
            in->phase = HTTP_IN_BAD;
            in->status = -next;
            return;
        }
        in->state = next;
    }
}

bool http_in_end(http_in_t *in) {
    if (in->phase == HTTP_IN_BODY && in->state == TO_END)
        in->phase = HTTP_IN_DONE;
    return in->phase == HTTP_IN_DONE;
}
