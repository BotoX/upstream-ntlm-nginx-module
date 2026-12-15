#include <ngx_config.h>
#include <ngx_core.h>
#include <ngx_http.h>
#if (NGX_HTTP_V2)
#include <ngx_http_v2.h>
#endif

/* A compatible .so must include SSL wrappers if the host may use TLS peers. */
#if (NGX_COMPAT && !NGX_HTTP_SSL)
#error "NTLM compatible modules require --with-http_ssl_module"
#endif

/* --- Struct Definitions --- */
typedef enum {
    NGX_NTLM_NO_AUTH = 0,
    NGX_NTLM_OTHER_AUTH,
    NGX_NTLM_AUTH,
    NGX_NTLM_NEGOTIATE
} ngx_http_upstream_ntlm_scheme_t;

typedef enum {
    NGX_NTLM_INVALID_TOKEN = 0,
    NGX_NTLM_INITIAL_TOKEN,
    NGX_NTLM_RESPONSE_TOKEN,
    NGX_NTLM_CHALLENGE_TOKEN,
    NGX_NTLM_COMPLETE_TOKEN
} ngx_http_upstream_ntlm_token_t;

typedef struct {
    ngx_http_upstream_init_peer_pt original_init_peer;
    unsigned enabled:1;
} ngx_http_upstream_ntlm_srv_conf_t;

#define NGX_HTTP_UPSTREAM_NTLM_KEY_MAX_LEN 256

/* Context representing the pinned state between a client and an upstream */
typedef struct {
    ngx_http_upstream_srv_conf_t *upstream_srv_conf;
    ngx_connection_t *upstream_conn;
    ngx_sockaddr_t upstream_sockaddr;
    socklen_t upstream_socklen;
    u_char upstream_name_buf[256];
    ngx_str_t upstream_name;
    u_char key_buf[NGX_HTTP_UPSTREAM_NTLM_KEY_MAX_LEN];
    ngx_str_t key;
    ngx_msec_t pinned_time;
    ngx_http_upstream_ntlm_scheme_t scheme;
    unsigned pinned:1;
    unsigned pending:1;
} ngx_http_upstream_ntlm_ctx_t;

typedef struct {
    ngx_http_upstream_srv_conf_t *us;
    ngx_str_t key;
    unsigned has_key:1;
    unsigned key_invalid:1;
} ngx_http_upstream_ntlm_req_ctx_t;

typedef struct {
    ngx_http_upstream_ntlm_ctx_t *ctx;
    ngx_http_request_t *request;
    ngx_http_upstream_t *upstream;
    void *original_peer_data;
    ngx_event_get_peer_pt original_get_peer;
    ngx_event_free_peer_pt original_free_peer;
#if (NGX_HTTP_SSL)
    ngx_event_set_peer_session_pt original_set_session;
    ngx_event_save_peer_session_pt original_save_session;
#endif
    ngx_event_notify_peer_pt original_notify;
    ngx_str_t peer_name;
    ngx_str_t key;
    ngx_http_upstream_ntlm_scheme_t scheme;
    ngx_http_upstream_ntlm_token_t token;
    unsigned has_ntlm:1;
    unsigned cached:1;
} ngx_http_upstream_ntlm_peer_data_t;

/* --- Function Prototypes --- */
static void *ngx_http_upstream_ntlm_create_conf(ngx_conf_t *cf);
static char *ngx_http_upstream_ntlm_directive(ngx_conf_t *cf, ngx_command_t *cmd, void *conf);
static ngx_int_t ngx_http_upstream_init_ntlm_peer(ngx_http_request_t *r, ngx_http_upstream_srv_conf_t *us);
static ngx_int_t ngx_http_upstream_get_ntlm_peer(ngx_peer_connection_t *pc, void *data);
static void ngx_http_upstream_free_ntlm_peer(ngx_peer_connection_t *pc, void *data, ngx_uint_t state);
#if (NGX_HTTP_SSL)
static ngx_int_t ngx_http_upstream_ntlm_set_session(ngx_peer_connection_t *pc, void *data);
static void ngx_http_upstream_ntlm_save_session(ngx_peer_connection_t *pc, void *data);
#endif
static void ngx_http_upstream_ntlm_notify_peer(ngx_peer_connection_t *pc, void *data, ngx_uint_t type);

static ngx_http_upstream_ntlm_scheme_t ngx_http_upstream_ntlm_parse_scheme(ngx_str_t *value);
static ngx_int_t ngx_http_upstream_ntlm_der(ngx_str_t *input, u_char tag, ngx_str_t *value);
static ngx_http_upstream_ntlm_token_t ngx_http_upstream_ntlm_spnego(ngx_str_t token, ngx_uint_t challenge);
static ngx_int_t ngx_http_upstream_ntlm_decode_token(ngx_http_request_t *r, ngx_str_t encoded, ngx_http_upstream_ntlm_scheme_t scheme, ngx_uint_t challenge);
static ngx_int_t ngx_http_upstream_ntlm_check_challenge(ngx_http_upstream_ntlm_peer_data_t *my_data, ngx_http_upstream_ntlm_scheme_t scheme);
static ngx_flag_t ngx_http_upstream_ntlm_has_auth_header(ngx_http_request_t *r);
static ngx_flag_t ngx_http_upstream_ntlm_conn_dead(ngx_connection_t *c);
static void ngx_http_upstream_ntlm_check_idle_alive(ngx_http_upstream_ntlm_ctx_t *ctx);
static void ngx_http_upstream_ntlm_reset_ctx(ngx_http_upstream_ntlm_ctx_t *ctx);
static void ngx_http_upstream_ntlm_detach_pinned(ngx_http_upstream_ntlm_ctx_t *ctx);
static void ngx_http_upstream_ntlm_client_cleanup(void *data);
static void ngx_http_upstream_ntlm_upstream_cleanup(void *data);
static void ngx_http_upstream_ntlm_close_upstream(ngx_connection_t *c);
static void ngx_http_upstream_ntlm_upstream_close_handler(ngx_event_t *ev);
static void ngx_http_upstream_ntlm_dummy_handler(ngx_event_t *ev);

static ngx_http_upstream_ntlm_ctx_t *ngx_http_upstream_ntlm_client_get_ctx(ngx_connection_t *c, ngx_http_upstream_srv_conf_t *us, ngx_flag_t create);
static ngx_http_upstream_ntlm_ctx_t *ngx_http_upstream_ntlm_client_get_ctx_by_name(ngx_connection_t *c, ngx_str_t *name);
static ngx_pool_cleanup_t *ngx_http_upstream_ntlm_get_upstream_cleanup(ngx_connection_t *c, ngx_flag_t create);

static ngx_http_upstream_ntlm_req_ctx_t *ngx_http_upstream_ntlm_get_req_ctx(ngx_http_request_t *r, ngx_flag_t create);
static ngx_flag_t ngx_http_upstream_ntlm_key_matches(ngx_http_upstream_ntlm_ctx_t *ctx, ngx_str_t *key);
static ngx_flag_t ngx_http_upstream_ntlm_req_key_matches(ngx_http_request_t *r, ngx_http_upstream_ntlm_ctx_t *ctx);

static ngx_int_t ngx_http_upstream_ntlm_add_variables(ngx_conf_t *cf);
static ngx_int_t ngx_http_upstream_ntlm_pinned_var(ngx_http_request_t *r, ngx_http_variable_value_t *v, uintptr_t data);
static ngx_int_t ngx_http_upstream_ntlm_pinned_prefix_var(ngx_http_request_t *r, ngx_http_variable_value_t *v, uintptr_t data);
static void ngx_http_upstream_ntlm_set_key_var(ngx_http_request_t *r, ngx_http_variable_value_t *v, uintptr_t data);
static ngx_int_t ngx_http_upstream_ntlm_get_key_var(ngx_http_request_t *r, ngx_http_variable_value_t *v, uintptr_t data);

static ngx_int_t ngx_http_upstream_ntlm_postconfiguration(ngx_conf_t *cf);
#if (NGX_HTTP_V2)
static ngx_int_t ngx_http_upstream_ntlm_httpv2_send_rst_stream(ngx_http_v2_connection_t *h2c, ngx_uint_t sid, ngx_uint_t status);
static ngx_int_t ngx_http_upstream_ntlm_httpv2_send_goaway(ngx_http_v2_connection_t *h2c, ngx_uint_t status);
static ngx_int_t ngx_http_upstream_ntlm_access_handler(ngx_http_request_t *r);
#endif

/* --- Module Variables --- */
static ngx_http_variable_t ngx_http_upstream_ntlm_vars[] = {
    { ngx_string("ntlm_pinned"), NULL,
      ngx_http_upstream_ntlm_pinned_var, 0,
      NGX_HTTP_VAR_NOCACHEABLE, 0 },
    { ngx_string("ntlm_pinned_"), NULL,
      ngx_http_upstream_ntlm_pinned_prefix_var, 0,
      NGX_HTTP_VAR_NOCACHEABLE | NGX_HTTP_VAR_PREFIX, 0 },
    { ngx_string("ntlm_key"),
      ngx_http_upstream_ntlm_set_key_var,
      ngx_http_upstream_ntlm_get_key_var, 0,
      NGX_HTTP_VAR_CHANGEABLE | NGX_HTTP_VAR_NOCACHEABLE, 0 },
    ngx_http_null_variable
};

/* --- Module Registration --- */
static ngx_command_t ngx_http_upstream_ntlm_commands[] = {
    { ngx_string("ntlm"),
      NGX_HTTP_UPS_CONF | NGX_CONF_NOARGS,
      ngx_http_upstream_ntlm_directive,
      NGX_HTTP_SRV_CONF_OFFSET,
      0,
      NULL },
    ngx_null_command
};

static ngx_http_module_t ngx_http_upstream_ntlm_module_ctx = {
    ngx_http_upstream_ntlm_add_variables,     /* preconfiguration */
    ngx_http_upstream_ntlm_postconfiguration, /* postconfiguration */
    NULL,                                     /* create main configuration */
    NULL,                                     /* init main configuration */
    ngx_http_upstream_ntlm_create_conf,       /* create server configuration */
    NULL,                                     /* merge server configuration */
    NULL,                                     /* create location configuration */
    NULL                                      /* merge location configuration */
};

ngx_module_t ngx_http_upstream_ntlm_module = {
    NGX_MODULE_V1,
    &ngx_http_upstream_ntlm_module_ctx, /* module context */
    ngx_http_upstream_ntlm_commands,    /* module directives */
    NGX_HTTP_MODULE,                    /* module type */
    NULL,                               /* init master */
    NULL,                               /* init module */
    NULL,                               /* init process */
    NULL,                               /* init thread */
    NULL,                               /* exit thread */
    NULL,                               /* exit process */
    NULL,                               /* exit master */
    NGX_MODULE_V1_PADDING
};

/* --- Helpers --- */
static ngx_http_upstream_ntlm_scheme_t
ngx_http_upstream_ntlm_parse_scheme(ngx_str_t *value)
{
    ngx_str_t name;

    while (value->len && (value->data[0] == ' ' || value->data[0] == '\t')) {
        value->data++;
        value->len--;
    }

    if (value->len == 0) {
        return NGX_NTLM_NO_AUTH;
    }

    name = *value;
    while (value->len && value->data[0] != ' ' && value->data[0] != '\t') {
        value->data++;
        value->len--;
    }
    name.len -= value->len;

    while (value->len && (value->data[0] == ' ' || value->data[0] == '\t')) {
        value->data++;
        value->len--;
    }

    if (name.len == 4
        && ngx_strncasecmp(name.data, (u_char *) "NTLM", 4) == 0)
    {
        return NGX_NTLM_AUTH;
    }

    if (name.len == 9
        && ngx_strncasecmp(name.data, (u_char *) "Negotiate", 9) == 0)
    {
        return NGX_NTLM_NEGOTIATE;
    }

    return NGX_NTLM_OTHER_AUTH;
}

static ngx_int_t
ngx_http_upstream_ntlm_der(ngx_str_t *input, u_char tag, ngx_str_t *value)
{
    u_char *p, *last;
    size_t len, n;

    p = input->data;
    last = p + input->len;
    if (input->len < 2 || *p++ != tag) {
        return NGX_ERROR;
    }

    len = *p++;
    if (len & 0x80) {
        n = len & 0x7f;
        if (n == 0 || n > sizeof(size_t) || n > (size_t) (last - p)
            || *p == 0)
        {
            return NGX_ERROR;
        }
        len = 0;
        while (n--) {
            len = (len << 8) | *p++;
        }
        if (len < 128) {
            return NGX_ERROR;
        }
    }

    if (len > (size_t) (last - p)) {
        return NGX_ERROR;
    }

    value->data = p;
    value->len = len;
    input->data = p + len;
    input->len = last - input->data;
    return NGX_OK;
}

static ngx_http_upstream_ntlm_token_t
ngx_http_upstream_ntlm_spnego(ngx_str_t token, ngx_uint_t challenge)
{
    ngx_str_t sequence, field, value;
    ngx_uint_t state, payload, previous, tag;
    u_char inner;

    if (ngx_http_upstream_ntlm_der(&token, 0xa1, &field) != NGX_OK
        || token.len
        || ngx_http_upstream_ntlm_der(&field, 0x30, &sequence) != NGX_OK
        || field.len)
    {
        return NGX_NTLM_INVALID_TOKEN;
    }

    /* SPNEGO negState values are 0..3; 4 indicates absent optional negState */
    state = 4;
    payload = 0;
    previous = 0;
    while (sequence.len) {
        tag = sequence.data[0];
        if (tag < 0xa0 || tag > 0xa3 || tag <= previous
            || ngx_http_upstream_ntlm_der(&sequence, (u_char) tag, &field) != NGX_OK)
        {
            return NGX_NTLM_INVALID_TOKEN;
        }

        previous = tag;
        inner = (tag == 0xa0) ? 0x0a : (tag == 0xa1) ? 0x06 : 0x04;
        if (ngx_http_upstream_ntlm_der(&field, inner, &value) != NGX_OK
            || field.len || value.len == 0)
        {
            return NGX_NTLM_INVALID_TOKEN;
        }

        if (tag == 0xa0) {
            if (value.len != 1 || value.data[0] > 3) {
                return NGX_NTLM_INVALID_TOKEN;
            }
            state = value.data[0];
        } else if (tag >= 0xa2) {
            payload = 1;
        }
    }

    if (!challenge) {
        return (payload && state != 2)
               ? NGX_NTLM_RESPONSE_TOKEN : NGX_NTLM_INVALID_TOKEN;
    }

    if (state == 0 || state == 2) {
        /* accept-completed (0) and reject (2) end continuation eligibility */
        return NGX_NTLM_COMPLETE_TOKEN;
    }

    return (state == 1 || state == 3 || payload)
           ? NGX_NTLM_CHALLENGE_TOKEN : NGX_NTLM_INVALID_TOKEN;
}

static ngx_int_t
ngx_http_upstream_ntlm_decode_token(ngx_http_request_t *r, ngx_str_t encoded,
    ngx_http_upstream_ntlm_scheme_t scheme, ngx_uint_t challenge)
{
    ngx_str_t token, body;
    size_t i, pad;

    while (encoded.len
           && (encoded.data[encoded.len - 1] == ' '
               || encoded.data[encoded.len - 1] == '\t'))
    {
        encoded.len--;
    }

    if (encoded.len == 0) {
        return NGX_NTLM_INVALID_TOKEN;
    }

    /*
     * ngx_decode_base64() stops scanning at the first '=' without inspecting
     * trailing bytes; enforce RFC 9110 token68 padding rules explicitly.
     */
    pad = 0;
    for (i = 0; i < encoded.len; i++) {
        if (encoded.data[i] == '=') {
            pad = encoded.len - i;
            if (pad > 2 || (encoded.len % 4) != 0) {
                return NGX_NTLM_INVALID_TOKEN;
            }
            for (; i < encoded.len; i++) {
                if (encoded.data[i] != '=') {
                    return NGX_NTLM_INVALID_TOKEN;
                }
            }
            break;
        }
    }

    token.data = ngx_pnalloc(r->pool, ngx_base64_decoded_length(encoded.len));
    if (token.data == NULL) {
        return NGX_ERROR;
    }

    if (ngx_decode_base64(&token, &encoded) != NGX_OK) {
        return NGX_NTLM_INVALID_TOKEN;
    }

    if (token.len >= 12 && ngx_memcmp(token.data, "NTLMSSP\0", 8) == 0) {
        if (token.data[9] || token.data[10] || token.data[11]) {
            return NGX_NTLM_INVALID_TOKEN;
        }

        switch (token.data[8]) {
        case 1:
            return challenge ? NGX_NTLM_INVALID_TOKEN : NGX_NTLM_INITIAL_TOKEN;
        case 2:
            return challenge ? NGX_NTLM_CHALLENGE_TOKEN : NGX_NTLM_INVALID_TOKEN;
        case 3:
            return challenge ? NGX_NTLM_INVALID_TOKEN : NGX_NTLM_RESPONSE_TOKEN;
        default:
            return NGX_NTLM_INVALID_TOKEN;
        }
    }

    if (scheme == NGX_NTLM_NEGOTIATE && token.len > 0) {
        if (!challenge && token.data[0] == 0x60) {
            return (ngx_http_upstream_ntlm_der(&token, 0x60, &body) == NGX_OK
                    && token.len == 0 && body.len > 0)
                   ? NGX_NTLM_INITIAL_TOKEN : NGX_NTLM_INVALID_TOKEN;
        }
        return ngx_http_upstream_ntlm_spnego(token, challenge);
    }

    return NGX_NTLM_INVALID_TOKEN;
}

/*
 * Inspect upstream WWW-Authenticate headers for a matching continuation challenge.
 * Returns 1 for a matching challenge, 0 for an explicit header without continuation,
 * NGX_DECLINED if no WWW-Authenticate headers are present, or NGX_ERROR on OOM.
 */
static ngx_int_t
ngx_http_upstream_ntlm_check_challenge(ngx_http_upstream_ntlm_peer_data_t *my_data,
    ngx_http_upstream_ntlm_scheme_t scheme)
{
    ngx_list_part_t *part;
    ngx_table_elt_t *header;
    ngx_str_t value, entry;
    ngx_uint_t i, quoted, seen;
    ngx_int_t token;
    u_char *p, *start, *last;

    part = &my_data->upstream->headers_in.headers.part;
    header = part->elts;
    seen = 0;

    for (i = 0; /* void */; i++) {
        if (i == part->nelts) {
            if (part->next == NULL) {
                break;
            }
            part = part->next;
            header = part->elts;
            i = 0;
        }

        if (header[i].hash == 0
            || header[i].key.len != sizeof("WWW-Authenticate") - 1
            || ngx_strncasecmp(header[i].key.data,
                               (u_char *) "WWW-Authenticate",
                               sizeof("WWW-Authenticate") - 1) != 0)
        {
            continue;
        }

        seen = 1;
        value = header[i].value;
        p = value.data;
        last = p + value.len;

        while (p < last) {
            while (p < last && (*p == ',' || *p == ' ' || *p == '\t')) {
                p++;
            }

            start = p;
            quoted = 0;
            while (p < last) {
                if (*p == '\\' && quoted && p + 1 < last) {
                    p += 2;
                    continue;
                }
                if (*p == '"') {
                    quoted = !quoted;
                } else if (*p == ',' && !quoted) {
                    break;
                }
                p++;
            }

            entry.data = start;
            entry.len = p - start;
            if (ngx_http_upstream_ntlm_parse_scheme(&entry) != scheme) {
                continue;
            }

            token = ngx_http_upstream_ntlm_decode_token(my_data->request, entry,
                                                        scheme, 1);
            if (token == NGX_ERROR) {
                return NGX_ERROR;
            }
            if (token == NGX_NTLM_CHALLENGE_TOKEN) {
                return 1;
            }
            if (token == NGX_NTLM_COMPLETE_TOKEN) {
                return 0;
            }
        }
    }

    return seen ? 0 : NGX_DECLINED;
}

static ngx_flag_t
ngx_http_upstream_ntlm_has_auth_header(ngx_http_request_t *r)
{
    ngx_str_t auth_hdr;
    ngx_http_upstream_ntlm_scheme_t scheme;

    if (r->headers_in.authorization == NULL
        || r->headers_in.authorization->hash == 0)
    {
        return 0;
    }

    auth_hdr = r->headers_in.authorization->value;
    scheme = ngx_http_upstream_ntlm_parse_scheme(&auth_hdr);

    return (scheme == NGX_NTLM_AUTH || scheme == NGX_NTLM_NEGOTIATE);
}

static ngx_flag_t
ngx_http_upstream_ntlm_conn_dead(ngx_connection_t *c)
{
    return c->close
           || c->read->eof
           || c->read->error
           || c->read->timedout
           || c->write->error
           || c->write->timedout;
}

/*
 * Proactively verify that an idle pinned upstream socket has not been closed
 * or dirtied by the backend before epoll delivered its read event. This ensures
 * $ntlm_pinned / $ntlm_pinned_<upstream> (e.g. in access_by_lua_*) and
 * get_ntlm_peer never treat a half-closed socket as alive on POST / unbuffered
 * requests that Nginx cannot retry once bytes are sent.
 */
static void
ngx_http_upstream_ntlm_check_idle_alive(ngx_http_upstream_ntlm_ctx_t *ctx)
{
    ngx_connection_t *uc;
    char buf[1];
    int n;

    if (ctx == NULL || !ctx->pinned || ctx->upstream_conn == NULL) {
        return;
    }

    uc = ctx->upstream_conn;
    if (uc->fd == (ngx_socket_t) -1 || ngx_http_upstream_ntlm_conn_dead(uc)) {
        ngx_http_upstream_ntlm_detach_pinned(ctx);
        return;
    }

    n = recv(uc->fd, buf, 1, MSG_PEEK);
    if (n == -1 && (ngx_socket_errno == NGX_EAGAIN || ngx_socket_errno == NGX_EINTR)) {
        if (uc->read->ready) {
            uc->read->ready = 0;
            if (ngx_handle_read_event(uc->read, 0) != NGX_OK) {
                ngx_http_upstream_ntlm_detach_pinned(ctx);
            }
        }
        return;
    }

    ngx_http_upstream_ntlm_detach_pinned(ctx);
}

static void
ngx_http_upstream_ntlm_reset_ctx(ngx_http_upstream_ntlm_ctx_t *ctx)
{
    ctx->upstream_conn = NULL;
    ctx->pinned_time = 0;
    ctx->scheme = NGX_NTLM_NO_AUTH;
    ctx->pinned = 0;
    ctx->pending = 0;
    ctx->upstream_socklen = 0;
    ctx->upstream_name.len = 0;
    ctx->upstream_name.data = NULL;
    ctx->key.len = 0;
    ctx->key.data = NULL;
    ngx_memzero(ctx->key_buf, sizeof(ctx->key_buf));
}

static void
ngx_http_upstream_ntlm_detach_pinned(ngx_http_upstream_ntlm_ctx_t *ctx)
{
    ngx_connection_t *uc = ctx->upstream_conn;
    ngx_pool_cleanup_t *cln;

    ngx_http_upstream_ntlm_reset_ctx(ctx);

    if (uc) {
        cln = ngx_http_upstream_ntlm_get_upstream_cleanup(uc, 0);
        if (cln) {
            cln->data = NULL;
        }

        ngx_http_upstream_ntlm_close_upstream(uc);
    }
}

static ngx_http_upstream_ntlm_req_ctx_t *
ngx_http_upstream_ntlm_get_req_ctx(ngx_http_request_t *r, ngx_flag_t create)
{
    ngx_http_upstream_ntlm_req_ctx_t *rctx;

    rctx = ngx_http_get_module_ctx(r, ngx_http_upstream_ntlm_module);
    if (rctx != NULL || !create) {
        return rctx;
    }

    rctx = ngx_pcalloc(r->pool, sizeof(ngx_http_upstream_ntlm_req_ctx_t));
    if (rctx == NULL) {
        return NULL;
    }

    ngx_http_set_ctx(r, rctx, ngx_http_upstream_ntlm_module);
    return rctx;
}

static ngx_flag_t
ngx_http_upstream_ntlm_key_matches(ngx_http_upstream_ntlm_ctx_t *ctx, ngx_str_t *key)
{
    size_t len = (key != NULL) ? key->len : 0;

    if (ctx->key.len != len) {
        return 0;
    }

    if (len == 0) {
        return 1;
    }

    return (ngx_memcmp(ctx->key.data, key->data, len) == 0);
}

static ngx_flag_t
ngx_http_upstream_ntlm_req_key_matches(ngx_http_request_t *r,
    ngx_http_upstream_ntlm_ctx_t *ctx)
{
    ngx_http_upstream_ntlm_req_ctx_t *rctx;

    rctx = ngx_http_upstream_ntlm_get_req_ctx(r, 0);
    if (rctx != NULL && rctx->key_invalid) {
        return 0;
    }

    return ngx_http_upstream_ntlm_key_matches(ctx, rctx ? &rctx->key : NULL);
}

/* --- Variables $ntlm_pinned, $ntlm_pinned_<upstream_name>, and $ntlm_key --- */
static ngx_connection_t *
ngx_http_upstream_ntlm_get_client_conn(ngx_http_request_t *r)
{
#if (NGX_HTTP_V2)
    if (r->stream) {
        return r->stream->connection->connection;
    }
#endif
    return r->connection;
}

static ngx_int_t
ngx_http_upstream_ntlm_format_pinned_var(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, ngx_http_upstream_ntlm_ctx_t *ctx)
{
    ngx_http_upstream_ntlm_check_idle_alive(ctx);

    if (ctx != NULL && ctx->pinned && ngx_http_upstream_ntlm_req_key_matches(r, ctx)) {
        ngx_msec_t elapsed_ms = ngx_current_msec - ctx->pinned_time;

        v->data = ngx_pnalloc(r->pool, NGX_INT64_LEN);
        if (v->data == NULL) {
            return NGX_ERROR;
        }
        v->len = ngx_sprintf(v->data, "%M", elapsed_ms) - v->data;
    } else {
        v->len = 0;
        v->data = (u_char *) "";
    }

    v->valid = 1;
    v->no_cacheable = 1;
    v->not_found = 0;

    return NGX_OK;
}

static ngx_int_t
ngx_http_upstream_ntlm_pinned_var(ngx_http_request_t *r, ngx_http_variable_value_t *v, uintptr_t data) {
    ngx_connection_t *c;
    ngx_pool_cleanup_t *cln;
    ngx_http_upstream_ntlm_ctx_t *ctx = NULL;
    ngx_http_upstream_ntlm_req_ctx_t *rctx;
    ngx_http_upstream_srv_conf_t *us = NULL;

    c = ngx_http_upstream_ntlm_get_client_conn(r);

    if (c == NULL || c->pool == NULL || c->close) {
        ngx_log_debug0(NGX_LOG_DEBUG_HTTP,
                       r->connection ? r->connection->log : ngx_cycle->log, 0,
                       "ntlm: pinned var: client connection is already closing, skipping ctx");
        v->not_found = 1;
        return NGX_OK;
    }

    /* Try the cached upstream first, works at log phase too */
    rctx = ngx_http_upstream_ntlm_get_req_ctx(r, 0);
    if (rctx != NULL && rctx->us != NULL) {
        us = rctx->us;
    } else if (r->upstream) {
        /* Fallback: variable evaluated before init_peer ran (e.g. proxy_set_header) */
        if (r->upstream->upstream) {
            us = r->upstream->upstream;
        } else if (r->upstream->conf) {
            us = r->upstream->conf->upstream;
        }
    }

    /*
     * Note: When evaluated in access_by_lua_* (NGX_HTTP_ACCESS_PHASE), r->upstream
     * has not been created yet so us is NULL; fall back to matching any live pinned
     * ctx on the client connection whose key matches the current request's $ntlm_key.
     */
    if (us != NULL) {
        ctx = ngx_http_upstream_ntlm_client_get_ctx(c, us, 0);
    } else {
        for (cln = c->pool->cleanup; cln; cln = cln->next) {
            if (cln->handler == ngx_http_upstream_ntlm_client_cleanup) {
                ngx_http_upstream_ntlm_ctx_t *cand = cln->data;
                ngx_http_upstream_ntlm_check_idle_alive(cand);
                if (cand->pinned && ngx_http_upstream_ntlm_req_key_matches(r, cand)) {
                    ctx = cand;
                    break;
                }
            }
        }
    }

    return ngx_http_upstream_ntlm_format_pinned_var(r, v, ctx);
}

static ngx_int_t
ngx_http_upstream_ntlm_pinned_prefix_var(ngx_http_request_t *r, ngx_http_variable_value_t *v, uintptr_t data) {
    ngx_str_t *var_name = (ngx_str_t *) data;
    ngx_str_t upstream_name;
    ngx_connection_t *c;
    ngx_http_upstream_ntlm_ctx_t *ctx;
    size_t prefix_len = sizeof("ntlm_pinned_") - 1;

    c = ngx_http_upstream_ntlm_get_client_conn(r);

    if (c == NULL || c->pool == NULL || c->close) {
        ngx_log_debug0(NGX_LOG_DEBUG_HTTP,
                       r->connection ? r->connection->log : ngx_cycle->log, 0,
                       "ntlm: pinned prefix var: client connection is already closing, skipping ctx");
        v->not_found = 1;
        return NGX_OK;
    }

    if (var_name == NULL || var_name->len <= prefix_len) {
        return ngx_http_upstream_ntlm_format_pinned_var(r, v, NULL);
    }

    upstream_name.data = var_name->data + prefix_len;
    upstream_name.len = var_name->len - prefix_len;

    ctx = ngx_http_upstream_ntlm_client_get_ctx_by_name(c, &upstream_name);

    return ngx_http_upstream_ntlm_format_pinned_var(r, v, ctx);
}

static void
ngx_http_upstream_ntlm_set_key_var(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data)
{
    ngx_connection_t *c;
    ngx_pool_cleanup_t *cln;
    ngx_http_upstream_ntlm_ctx_t *ctx;
    ngx_http_upstream_ntlm_req_ctx_t *rctx;
    u_char *copy;

    rctx = ngx_http_upstream_ntlm_get_req_ctx(r, 1);
    if (rctx == NULL) {
        return;
    }

    rctx->has_key = 1;
    rctx->key_invalid = 0;
    rctx->key.len = 0;
    rctx->key.data = NULL;

    if (v == NULL || v->not_found || v->len == 0) {
        /* Explicitly clearing $ntlm_key releases any keyed pins on this client connection */
        c = ngx_http_upstream_ntlm_get_client_conn(r);
        if (c != NULL && c->pool != NULL && !c->close) {
            for (cln = c->pool->cleanup; cln; cln = cln->next) {
                if (cln->handler == ngx_http_upstream_ntlm_client_cleanup) {
                    ctx = cln->data;
                    if (ctx != NULL && ctx->key.len > 0
                        && (ctx->upstream_conn != NULL || ctx->pinned))
                    {
                        ngx_log_debug0(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                                       "ntlm: $ntlm_key cleared, releasing keyed pin");
                        ngx_http_upstream_ntlm_detach_pinned(ctx);
                    }
                }
            }
        }
        return;
    }

    if (v->len > NGX_HTTP_UPSTREAM_NTLM_KEY_MAX_LEN) {
        ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                      "ntlm: $ntlm_key length %uz exceeds maximum %uz; failing closed",
                      v->len, (size_t) NGX_HTTP_UPSTREAM_NTLM_KEY_MAX_LEN);
        rctx->key_invalid = 1;
        return;
    }

    copy = ngx_pnalloc(r->pool, v->len);
    if (copy == NULL) {
        rctx->key_invalid = 1;
        return;
    }

    ngx_memcpy(copy, v->data, v->len);
    rctx->key.data = copy;
    rctx->key.len = v->len;
}

static ngx_int_t
ngx_http_upstream_ntlm_get_key_var(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data)
{
    ngx_connection_t *c;
    ngx_http_upstream_ntlm_ctx_t *ctx;
    ngx_http_upstream_ntlm_req_ctx_t *rctx;
    ngx_http_upstream_srv_conf_t *us = NULL;

    rctx = ngx_http_upstream_ntlm_get_req_ctx(r, 0);
    if (rctx != NULL && rctx->has_key) {
        if (rctx->key_invalid || rctx->key.len == 0) {
            v->len = 0;
            v->data = (u_char *) "";
        } else {
            v->len = rctx->key.len;
            v->data = rctx->key.data;
        }
        v->valid = 1;
        v->no_cacheable = 1;
        v->not_found = 0;
        return NGX_OK;
    }

    c = ngx_http_upstream_ntlm_get_client_conn(r);
    if (c == NULL || c->pool == NULL || c->close) {
        v->not_found = 1;
        return NGX_OK;
    }

    if (rctx != NULL && rctx->us != NULL) {
        us = rctx->us;
    } else if (r->upstream) {
        if (r->upstream->upstream) {
            us = r->upstream->upstream;
        } else if (r->upstream->conf) {
            us = r->upstream->conf->upstream;
        }
    }

    ctx = ngx_http_upstream_ntlm_client_get_ctx(c, us, 0);
    ngx_http_upstream_ntlm_check_idle_alive(ctx);

    if (ctx != NULL && ctx->pinned && ctx->key.len > 0) {
        v->data = ngx_pnalloc(r->pool, ctx->key.len);
        if (v->data == NULL) {
            return NGX_ERROR;
        }
        ngx_memcpy(v->data, ctx->key.data, ctx->key.len);
        v->len = ctx->key.len;
    } else {
        v->len = 0;
        v->data = (u_char *) "";
    }

    v->valid = 1;
    v->no_cacheable = 1;
    v->not_found = 0;
    return NGX_OK;
}

static ngx_int_t
ngx_http_upstream_ntlm_add_variables(ngx_conf_t *cf) {
    ngx_http_variable_t *var, *v;

    for (v = ngx_http_upstream_ntlm_vars; v->name.len; v++) {
        var = ngx_http_add_variable(cf, &v->name, v->flags);
        if (var == NULL) {
            return NGX_ERROR;
        }
        var->set_handler = v->set_handler;
        var->get_handler = v->get_handler;
        var->data = v->data;
    }

    return NGX_OK;
}

/* --- Configuration Boilerplate --- */
static void *
ngx_http_upstream_ntlm_create_conf(ngx_conf_t *cf) {
    ngx_http_upstream_ntlm_srv_conf_t *conf;

    conf = ngx_pcalloc(cf->pool, sizeof(ngx_http_upstream_ntlm_srv_conf_t));
    if (conf == NULL) {
        return NULL;
    }

    return conf;
}

static char *
ngx_http_upstream_ntlm_directive(ngx_conf_t *cf, ngx_command_t *cmd, void *conf) {
    ngx_http_upstream_ntlm_srv_conf_t *ncf = conf;

    if (ncf->enabled) {
        return "is duplicate";
    }

    /* Defer peer.init wrapping to postconfiguration so balancing/keepalive run first */
    ncf->enabled = 1;

    return NGX_CONF_OK;
}

/* --- State & Cleanup Management --- */

/* Get or Create the Context attached to the Client Connection */
static ngx_http_upstream_ntlm_ctx_t *
ngx_http_upstream_ntlm_client_get_ctx(ngx_connection_t *c, ngx_http_upstream_srv_conf_t *us, ngx_flag_t create) {
    ngx_pool_cleanup_t *cln;
    ngx_http_upstream_ntlm_ctx_t *ctx;

    for (cln = c->pool->cleanup; cln; cln = cln->next) {
        if (cln->handler == ngx_http_upstream_ntlm_client_cleanup) {
            ctx = cln->data;
            if (us == NULL) {
                ngx_http_upstream_ntlm_check_idle_alive(ctx);
                if (ctx->pinned) {
                    return ctx;
                }
            } else if (ctx->upstream_srv_conf == us) {
                return ctx;
            }
        }
    }

    if (!create) {
        return NULL;
    }

    cln = ngx_pool_cleanup_add(c->pool, sizeof(ngx_http_upstream_ntlm_ctx_t));
    if (cln == NULL) {
        return NULL;
    }
    ctx = (ngx_http_upstream_ntlm_ctx_t *) cln->data;
    ngx_memzero(ctx, sizeof(ngx_http_upstream_ntlm_ctx_t));

    ctx->upstream_srv_conf = us;
    cln->handler = ngx_http_upstream_ntlm_client_cleanup;
    cln->data = ctx;

    return ctx;
}

/* Lookup Context attached to the Client Connection by upstream name (case-insensitive) */
static ngx_http_upstream_ntlm_ctx_t *
ngx_http_upstream_ntlm_client_get_ctx_by_name(ngx_connection_t *c, ngx_str_t *name) {
    ngx_pool_cleanup_t *cln;
    ngx_http_upstream_ntlm_ctx_t *ctx;

    for (cln = c->pool->cleanup; cln; cln = cln->next) {
        if (cln->handler == ngx_http_upstream_ntlm_client_cleanup) {
            ctx = cln->data;
            if (ctx->upstream_srv_conf != NULL
                && ctx->upstream_srv_conf->host.len == name->len
                && ngx_strncasecmp(ctx->upstream_srv_conf->host.data, name->data, name->len) == 0)
            {
                return ctx;
            }
        }
    }

    return NULL;
}

/* Helper to find our cleanup in the Upstream Connection pool to avoid duplicates */
static ngx_pool_cleanup_t *
ngx_http_upstream_ntlm_get_upstream_cleanup(ngx_connection_t *c, ngx_flag_t create) {
    ngx_pool_cleanup_t *cln;
    if (!c->pool) {
        return NULL;
    }

    for (cln = c->pool->cleanup; cln; cln = cln->next) {
        if (cln->handler == ngx_http_upstream_ntlm_upstream_cleanup) {
            return cln;
        }
    }

    if (!create) {
        return NULL;
    }

    cln = ngx_pool_cleanup_add(c->pool, 0);
    if (cln == NULL) {
        return NULL;
    }

    cln->handler = ngx_http_upstream_ntlm_upstream_cleanup;

    return cln;
}

/* Triggered when Client drops/closes */
static void
ngx_http_upstream_ntlm_client_cleanup(void *data) {
    ngx_http_upstream_ntlm_ctx_t *ctx = data;

    ngx_log_debug1(NGX_LOG_DEBUG_HTTP, ngx_cycle->log, 0, "ntlm: client cleanup %p", ctx);

    if (ctx->upstream_conn) {
        ngx_log_debug1(NGX_LOG_DEBUG_HTTP, ngx_cycle->log, 0,
                       "ntlm: client dropped, closing pinned upstream %p", ctx->upstream_conn);
        ngx_http_upstream_ntlm_detach_pinned(ctx);
    }
}

/* Triggered when Upstream is destroyed (e.g. backend timed out or closed) */
static void
ngx_http_upstream_ntlm_upstream_cleanup(void *data) {
    ngx_http_upstream_ntlm_ctx_t *ctx = data;

    if (ctx) {
        ngx_log_debug1(NGX_LOG_DEBUG_HTTP, ngx_cycle->log, 0, "ntlm: upstream cleanup %p", ctx);
        ngx_http_upstream_ntlm_reset_ctx(ctx);
    }
}

static void
ngx_http_upstream_ntlm_close_upstream(ngx_connection_t *c)
{
    if (c->write->timer_set) {
        ngx_del_timer(c->write);
    }
    if (c->read->timer_set) {
        ngx_del_timer(c->read);
    }

    c->read->handler = ngx_http_upstream_ntlm_dummy_handler;
    c->write->handler = ngx_http_upstream_ntlm_dummy_handler;

    c->data = NULL;
    c->idle = 0;
    c->log = ngx_cycle->log;
    c->read->log = ngx_cycle->log;
    c->write->log = ngx_cycle->log;
    if (c->pool) {
        c->pool->log = ngx_cycle->log;
    }

#if (NGX_HTTP_SSL)
    if (c->ssl) {
        c->ssl->no_wait_shutdown = 1;
        c->ssl->no_send_shutdown = 1;

        if (ngx_ssl_shutdown(c) == NGX_AGAIN) {
            c->ssl->handler = ngx_http_upstream_ntlm_close_upstream;
            return;
        }
    }
#endif

    if (c->pool) {
        ngx_destroy_pool(c->pool);
        c->pool = NULL;
    }
    ngx_close_connection(c);
}

/* --- Core Logic --- */

static ngx_int_t
ngx_http_upstream_init_ntlm_peer(ngx_http_request_t *r, ngx_http_upstream_srv_conf_t *us) {
    ngx_connection_t *c;
    ngx_http_upstream_ntlm_peer_data_t *my_data;
    ngx_http_upstream_ntlm_srv_conf_t *ncf;
    ngx_http_upstream_ntlm_req_ctx_t *rctx;
    ngx_http_upstream_ntlm_ctx_t *ctx;
    ngx_http_upstream_ntlm_scheme_t scheme = NGX_NTLM_NO_AUTH;
    ngx_http_upstream_ntlm_token_t token = NGX_NTLM_INVALID_TOKEN;
    ngx_flag_t has_ntlm = 0;

    ncf = ngx_http_conf_upstream_srv_conf(us, ngx_http_upstream_ntlm_module);

    if (r->headers_in.authorization != NULL
        && r->headers_in.authorization->hash != 0)
    {
        ngx_str_t auth_hdr = r->headers_in.authorization->value;
        scheme = ngx_http_upstream_ntlm_parse_scheme(&auth_hdr);
        if (scheme == NGX_NTLM_AUTH || scheme == NGX_NTLM_NEGOTIATE) {
            ngx_int_t decoded;
            has_ntlm = 1;
            ngx_log_debug0(NGX_LOG_DEBUG_HTTP, r->connection->log, 0, "ntlm: auth header found");
            decoded = ngx_http_upstream_ntlm_decode_token(r, auth_hdr, scheme, 0);
            if (decoded == NGX_ERROR) {
                return NGX_ERROR;
            }
            token = (ngx_http_upstream_ntlm_token_t) decoded;
        }
    }

#if (NGX_HTTP_V2)
    if (r->stream) {
        if (has_ntlm) {
            ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                          "ntlm: init peer called on HTTP/2 stream with NTLM/Negotiate auth");
            return NGX_ERROR;
        }
        /* Allow non-NTLM / initial unauthenticated HTTP/2 requests to proceed unpinned */
        return ncf->original_init_peer(r, us);
    }
#endif

#if (NGX_HTTP_V3)
    if (r->connection->quic) {
        if (has_ntlm) {
            ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                          "ntlm: NTLM/Negotiate is incompatible with HTTP/3 (QUIC)");
            return NGX_ERROR;
        }
        /* Allow non-NTLM / initial unauthenticated HTTP/3 requests to proceed unpinned */
        return ncf->original_init_peer(r, us);
    }
#endif

    /* Do not share main request's pinned connection state with concurrent subrequests */
    if (r != r->main) {
        if (has_ntlm) {
            ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                          "ntlm: NTLM/Negotiate pinning is not supported on subrequests");
            return NGX_ERROR;
        }
        return ncf->original_init_peer(r, us);
    }

    c = r->connection;

    /* cache upstream for the request lifecycle, preserving any $ntlm_key set earlier */
    rctx = ngx_http_upstream_ntlm_get_req_ctx(r, 1);
    if (rctx == NULL) {
        return NGX_ERROR;
    }
    rctx->us = us;

    if (rctx->key_invalid) {
        ctx = ngx_http_upstream_ntlm_client_get_ctx(c, us, 0);
        if (ctx != NULL && (ctx->upstream_conn != NULL || ctx->pinned)) {
            ngx_http_upstream_ntlm_detach_pinned(ctx);
        }
        return NGX_ERROR;
    }

    if (ncf->original_init_peer(r, us) != NGX_OK) {
        return NGX_ERROR;
    }

    /*
     * If the client switched to a different non-empty Authorization scheme
     * (e.g. Basic/Bearer) on an already-pinned connection, tear down the NTLM pin
     * instead of mixing auth contexts. Empty values (e.g. OpenResty's
     * ngx.req.set_header("Authorization", "")) parse as NGX_NTLM_NO_AUTH.
     */
    if (scheme == NGX_NTLM_OTHER_AUTH) {
        ctx = ngx_http_upstream_ntlm_client_get_ctx(c, us, 0);
        if (ctx != NULL && (ctx->upstream_conn != NULL || ctx->pinned)) {
            ngx_log_debug0(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                           "ntlm: non-NTLM Authorization header on pinned connection, releasing pin");
            ngx_http_upstream_ntlm_detach_pinned(ctx);
        }
        return NGX_OK;
    }

    ctx = ngx_http_upstream_ntlm_client_get_ctx(c, us, has_ntlm);
    if (ctx == NULL) {
        /* Fail closed on OOM when NTLM/Negotiate auth is present so it cannot leak to keepalive */
        return has_ntlm ? NGX_ERROR : NGX_OK;
    }

    /*
     * If the connection is pinned to a different $ntlm_key (including keyed vs
     * unkeyed), tear down the old upstream socket before deciding whether to
     * wrap peer.get/free. If the current request carries new NTLM/Negotiate
     * credentials it will establish a fresh pin; otherwise it falls through
     * unpinned so the backend rejects it instead of inheriting the old session.
     */
    if ((ctx->pinned || ctx->upstream_conn != NULL)
        && !ngx_http_upstream_ntlm_key_matches(ctx, &rctx->key))
    {
        ngx_log_debug0(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                       "ntlm: $ntlm_key mismatch on pinned connection, releasing pin");
        ngx_http_upstream_ntlm_detach_pinned(ctx);
    }

    /*
     * If no NTLM/Negotiate header is present and there is no live pinned socket,
     * do not wrap peer.get/free so anonymous traffic uses shared keepalive and
     * never re-pins after a prior pin was dropped.
     */
    if (!has_ntlm && (!ctx->pinned || ctx->upstream_conn == NULL)) {
        return NGX_OK;
    }

    my_data = ngx_pcalloc(r->pool, sizeof(ngx_http_upstream_ntlm_peer_data_t));
    if (my_data == NULL) {
        return NGX_ERROR;
    }

    my_data->ctx = ctx;
    my_data->request = r;
    my_data->upstream = r->upstream;
    my_data->key = rctx->key;
    my_data->scheme = scheme;
    my_data->token = token;
    my_data->has_ntlm = has_ntlm;
    my_data->original_peer_data = r->upstream->peer.data;
    my_data->original_get_peer  = r->upstream->peer.get;
    my_data->original_free_peer = r->upstream->peer.free;

    r->upstream->peer.data = my_data;
    r->upstream->peer.get  = ngx_http_upstream_get_ntlm_peer;
    r->upstream->peer.free = ngx_http_upstream_free_ntlm_peer;

#if (NGX_HTTP_SSL)
    if (r->upstream->peer.set_session) {
        my_data->original_set_session = r->upstream->peer.set_session;
        r->upstream->peer.set_session = ngx_http_upstream_ntlm_set_session;
    }

    if (r->upstream->peer.save_session) {
        my_data->original_save_session = r->upstream->peer.save_session;
        r->upstream->peer.save_session = ngx_http_upstream_ntlm_save_session;
    }
#endif

    if (r->upstream->peer.notify) {
        my_data->original_notify = r->upstream->peer.notify;
        r->upstream->peer.notify = ngx_http_upstream_ntlm_notify_peer;
    }

    return NGX_OK;
}

static ngx_int_t
ngx_http_upstream_get_ntlm_peer(ngx_peer_connection_t *pc, void *data) {
    ngx_http_upstream_ntlm_peer_data_t *my_data = data;
    ngx_http_upstream_ntlm_ctx_t *ctx = my_data->ctx;
    ngx_connection_t *c;

    /* get_peer may be re-entered on retry; always clear cached state first */
    my_data->cached = 0;

    ngx_http_upstream_ntlm_check_idle_alive(ctx);

    if (ctx->pinned && ctx->upstream_conn != NULL) {
        c = ctx->upstream_conn;

        /*
         * Retire dead/closing sockets before reuse. An explicit Authorization
         * header may reuse a pinned socket only to answer a pending same-scheme
         * server challenge; new Type-1 / SPNEGO initial tokens, scheme changes,
         * or unsolicited/invalid continuations start a fresh upstream socket.
         */
        if (ngx_http_upstream_ntlm_conn_dead(c)
            || !ngx_http_upstream_ntlm_key_matches(ctx, &my_data->key)
            || (my_data->scheme != NGX_NTLM_NO_AUTH
                && (my_data->token != NGX_NTLM_RESPONSE_TOKEN
                    || !ctx->pending
                    || my_data->scheme != ctx->scheme)))
        {
            ngx_http_upstream_ntlm_detach_pinned(ctx);
        } else {
            if (ctx->upstream_name.len > 0) {
                my_data->peer_name.data = ngx_pnalloc(my_data->request->pool, ctx->upstream_name.len);
                if (my_data->peer_name.data == NULL) {
                    return NGX_ERROR;
                }
                my_data->peer_name.len = ctx->upstream_name.len;
                ngx_memcpy(my_data->peer_name.data, ctx->upstream_name.data, ctx->upstream_name.len);
                pc->name = &my_data->peer_name;
            } else {
                pc->name = &ctx->upstream_name;
            }

            c->idle = 0;
            c->sent = 0;
            c->data = NULL;
            c->log = pc->log;
            c->read->log = pc->log;
            c->write->log = pc->log;
            c->pool->log = pc->log;

            if (c->read->timer_set) {
                ngx_del_timer(c->read);
            }

            pc->connection = c;
            pc->sockaddr = &ctx->upstream_sockaddr.sockaddr;
            pc->socklen = ctx->upstream_socklen;
            pc->cached = 1;

            /* Claim it from pinned idle state */
            ctx->upstream_conn = NULL;
            my_data->cached = 1;

            return NGX_DONE;
        }
    }

    return my_data->original_get_peer(pc, my_data->original_peer_data);
}

static void
ngx_http_upstream_free_ntlm_peer(ngx_peer_connection_t *pc, void *data, ngx_uint_t state) {
    ngx_http_upstream_ntlm_peer_data_t *my_data = data;
    ngx_http_upstream_ntlm_ctx_t *ctx = my_data->ctx;
    ngx_connection_t *c = pc->connection;
    ngx_http_upstream_t *u = my_data->upstream;
    ngx_pool_cleanup_t *cln;
    ngx_http_upstream_ntlm_scheme_t effective_scheme;
    ngx_int_t pending;
    size_t name_len;

    /*
     * If a pinned socket failed/was retired and a subsequent retry ran without
     * NTLM/Negotiate auth, delegate directly to the underlying peer layer so
     * unauthenticated retry sockets are neither pinned nor leaked.
     */
    if (!my_data->cached && !my_data->has_ntlm) {
        my_data->original_free_peer(pc, my_data->original_peer_data, state);
        return;
    }

    if ((state & (NGX_PEER_FAILED | NGX_PEER_NEXT))
        || c == NULL
        || !u->keepalive
        || !u->request_body_sent
        || ngx_terminate
        || ngx_exiting
        || ngx_http_upstream_ntlm_conn_dead(c))
    {
        goto invalid;
    }

    if (ngx_handle_read_event(c->read, 0) != NGX_OK) {
        goto invalid;
    }

    effective_scheme = my_data->cached ? ctx->scheme : my_data->scheme;

    /* Perform all fallible operations before taking ownership (pc->connection = NULL) */
    pending = ngx_http_upstream_ntlm_check_challenge(my_data, effective_scheme);
    if (pending == NGX_ERROR) {
        goto invalid;
    }

    cln = ngx_http_upstream_ntlm_get_upstream_cleanup(c, 1);
    if (cln == NULL) {
        goto invalid;
    }

    /* Safety/Debug: guard against unexpected desync where another upstream conn was pinned */
    if (ctx->upstream_conn != NULL && ctx->upstream_conn != c) {
        ngx_log_error(NGX_LOG_EMERG, pc->log, 0,
                      "ntlm: state desync detected (ctx_conn:%p != curr_conn:%p); "
                      "safely closing orphaned upstream %p",
                      ctx->upstream_conn, c, ctx->upstream_conn);
        ngx_http_upstream_ntlm_detach_pinned(ctx);
    }

    cln->data = ctx;
    ctx->upstream_conn = c;
    ctx->scheme = effective_scheme;
    if (pending != NGX_DECLINED || my_data->scheme != NGX_NTLM_NO_AUTH) {
        ctx->pending = (pending == 1);
    }
    pc->connection = NULL;

    if (!ctx->pinned) {
        ctx->pinned_time = ngx_current_msec;
        ctx->pinned = 1;
    }

    if (!my_data->cached) {
        if (my_data->key.len > 0) {
            ngx_memcpy(ctx->key_buf, my_data->key.data, my_data->key.len);
            ctx->key.data = ctx->key_buf;
            ctx->key.len = my_data->key.len;
        } else {
            ctx->key.data = NULL;
            ctx->key.len = 0;
        }
    }

    if (!my_data->cached || ctx->upstream_socklen == 0) {
        ngx_log_debug1(NGX_LOG_DEBUG_HTTP, pc->log, 0,
                       "ntlm: pinned upstream connection %p", c);

        if (pc->sockaddr && pc->socklen <= sizeof(ctx->upstream_sockaddr)) {
            ngx_memcpy(&ctx->upstream_sockaddr, pc->sockaddr, pc->socklen);
            ctx->upstream_socklen = pc->socklen;
        }

        if (pc->name && pc->name->len > 0) {
            name_len = ngx_min(pc->name->len, sizeof(ctx->upstream_name_buf));
            ngx_memcpy(ctx->upstream_name_buf, pc->name->data, name_len);
            ctx->upstream_name.data = ctx->upstream_name_buf;
            ctx->upstream_name.len = name_len;
        }
    }

    if (!my_data->cached) {
        my_data->original_free_peer(pc, my_data->original_peer_data, 0);
    }

    c->read->delayed = 0;
    if (c->read->timer_set) {
        ngx_del_timer(c->read);
    }
    if (c->write->timer_set) {
        ngx_del_timer(c->write);
    }

    c->data = ctx;
    c->idle = 1;
    c->log = ngx_cycle->log;
    c->read->log = ngx_cycle->log;
    c->write->log = ngx_cycle->log;
    c->pool->log = ngx_cycle->log;

    c->write->handler = ngx_http_upstream_ntlm_dummy_handler;
    c->read->handler = ngx_http_upstream_ntlm_upstream_close_handler;

    if (c->read->ready) {
        ngx_http_upstream_ntlm_upstream_close_handler(c->read);
    }
    return;

invalid:
    ngx_http_upstream_ntlm_reset_ctx(ctx);
    if (my_data->cached) {
        /* No balancer lease was acquired; consume the try for this attempt */
        if (pc->tries) {
            pc->tries--;
        }
        return;
    }

    /*
     * Release balancer accounting without exposing a rejected NTLM/Negotiate
     * socket to shared keepalive pools; restore pc->connection so core closes it.
     */
    pc->connection = NULL;
    my_data->original_free_peer(pc, my_data->original_peer_data, state);
    pc->connection = c;
}

#if (NGX_HTTP_SSL)
static ngx_int_t
ngx_http_upstream_ntlm_set_session(ngx_peer_connection_t *pc, void *data) {
    ngx_http_upstream_ntlm_peer_data_t *my_data = data;
    if (!pc->connection || pc->cached || my_data->cached || !my_data->original_set_session) {
        return NGX_OK;  /* SSL session already active on pinned connection */
    }
    return my_data->original_set_session(pc, my_data->original_peer_data);
}

static void
ngx_http_upstream_ntlm_save_session(ngx_peer_connection_t *pc, void *data) {
    ngx_http_upstream_ntlm_peer_data_t *my_data = data;
    if (!pc->connection || pc->cached || my_data->cached || !my_data->original_save_session) {
        return;
    }
    my_data->original_save_session(pc, my_data->original_peer_data);
}
#endif

static void
ngx_http_upstream_ntlm_notify_peer(ngx_peer_connection_t *pc, void *data, ngx_uint_t type) {
    ngx_http_upstream_ntlm_peer_data_t *my_data = data;

    if (!my_data->cached && my_data->original_notify) {
        my_data->original_notify(pc, my_data->original_peer_data, type);
    }
}

static void
ngx_http_upstream_ntlm_upstream_close_handler(ngx_event_t *ev) {
    ngx_connection_t *c = ev->data;
    ngx_pool_cleanup_t *cln;
    ngx_http_upstream_ntlm_ctx_t *ctx = NULL;
    char buf[1];
    int n;

    if (c->close || c->read->timedout) {
        goto close;
    }

    n = recv(c->fd, buf, 1, MSG_PEEK);
    if (n == -1 && (ngx_socket_errno == NGX_EAGAIN || ngx_socket_errno == NGX_EINTR)) {
        ev->ready = 0;
        if (ngx_handle_read_event(c->read, 0) != NGX_OK) {
            goto close;
        }
        return;
    }

close:
    cln = ngx_http_upstream_ntlm_get_upstream_cleanup(c, 0);
    if (cln) {
        ctx = cln->data;
        cln->data = NULL;
    }

    ngx_log_debug2(NGX_LOG_DEBUG_HTTP, ev->log, 0, "ntlm: upstream backend closed %p (cln: %p)", c, cln);

    if (ctx) {
        ngx_http_upstream_ntlm_reset_ctx(ctx);
    }

    ngx_http_upstream_ntlm_close_upstream(c);
}

static void ngx_http_upstream_ntlm_dummy_handler(ngx_event_t *ev) { }

static ngx_int_t
ngx_http_upstream_ntlm_postconfiguration(ngx_conf_t *cf)
{
    ngx_uint_t i;
    ngx_http_upstream_main_conf_t *umcf;
    ngx_http_upstream_srv_conf_t **uscfp;
    ngx_http_upstream_ntlm_srv_conf_t *ncf;
#if (NGX_HTTP_V2)
    ngx_http_handler_pt *h;
    ngx_http_core_main_conf_t *cmcf;
#endif

    /*
     * Wrap peer.init in postconfiguration (after all modules' init_main_conf,
     * including ngx_http_upstream_keepalive_module in Nginx 1.29.7+/1.31)
     * so NTLM is always the outermost peer wrapper regardless of module order.
     */
    umcf = ngx_http_conf_get_module_main_conf(cf, ngx_http_upstream_module);
    uscfp = umcf->upstreams.elts;

    for (i = 0; i < umcf->upstreams.nelts; i++) {
        if (uscfp[i]->srv_conf == NULL || uscfp[i]->peer.init == NULL) {
            continue;
        }

        ncf = ngx_http_conf_upstream_srv_conf(uscfp[i], ngx_http_upstream_ntlm_module);
        if (!ncf->enabled) {
            continue;
        }

        ncf->original_init_peer = uscfp[i]->peer.init;
        uscfp[i]->peer.init = ngx_http_upstream_init_ntlm_peer;
    }

#if (NGX_HTTP_V2)
    cmcf = ngx_http_conf_get_module_main_conf(cf, ngx_http_core_module);

    /* Early for actual NTLM clients */
    h = ngx_array_push(&cmcf->phases[NGX_HTTP_PREACCESS_PHASE].handlers);
    if (h == NULL) {
        return NGX_ERROR;
    }
    *h = ngx_http_upstream_ntlm_access_handler;

#if (nginx_version >= 1013010)
    /* Late for NTLM header set from Lua */
    h = ngx_array_push(&cmcf->phases[NGX_HTTP_PRECONTENT_PHASE].handlers);
    if (h == NULL) {
        return NGX_ERROR;
    }
    *h = ngx_http_upstream_ntlm_access_handler;
#endif
#endif

    return NGX_OK;
}

/* --- HTTP/2 to HTTP/1.1 Downgrade Logic --- */
#if (NGX_HTTP_V2)
#define NGX_HTTP_V2_HTTP_1_1_REQUIRED 0xd
#define NGX_HTTP_V2_RST_STREAM_SIZE 4
#define NGX_HTTP_V2_GOAWAY_SIZE 8
#define NGX_HTTP_V2_FRAME_BUFFER_SIZE 24

static ngx_int_t
ngx_http_upstream_ntlm_httpv2_frame_handler(ngx_http_v2_connection_t *h2c,
    ngx_http_v2_out_frame_t *frame)
{
    ngx_buf_t  *buf;

    buf = frame->first->buf;

    if (buf->pos != buf->last) {
        return NGX_AGAIN;
    }

    /*
     * Do not recycle locally allocated frames into core's h2c->free_frames
     * to avoid buffer-size ABI assumptions across Nginx versions.
     */
    h2c->total_bytes += NGX_HTTP_V2_FRAME_HEADER_SIZE + frame->length;

    return NGX_OK;
}

static ngx_http_v2_out_frame_t *
ngx_http_upstream_ntlm_httpv2_get_frame(ngx_http_v2_connection_t *h2c, size_t length,
    ngx_uint_t type, u_char flags, ngx_uint_t sid)
{
    ngx_buf_t                *buf;
    ngx_pool_t               *pool;
    ngx_http_v2_out_frame_t  *frame;

    if (h2c->frames >= 10000) {
        ngx_log_error(NGX_LOG_INFO, h2c->connection->log, 0,
                      "http2 flood detected");

        h2c->connection->error = 1;
        return NULL;
    }

    pool = h2c->pool ? h2c->pool : h2c->connection->pool;

    frame = ngx_pcalloc(pool, sizeof(ngx_http_v2_out_frame_t));
    if (frame == NULL) {
        return NULL;
    }

    frame->first = ngx_alloc_chain_link(pool);
    if (frame->first == NULL) {
        return NULL;
    }

    buf = ngx_create_temp_buf(pool, NGX_HTTP_V2_FRAME_BUFFER_SIZE);
    if (buf == NULL) {
        return NULL;
    }

    buf->last_buf = 1;

    frame->first->buf = buf;
    frame->last = frame->first;

    frame->handler = ngx_http_upstream_ntlm_httpv2_frame_handler;

    h2c->frames++;

#if (NGX_DEBUG)
    if (length > NGX_HTTP_V2_FRAME_BUFFER_SIZE - NGX_HTTP_V2_FRAME_HEADER_SIZE)
    {
        ngx_log_error(NGX_LOG_ALERT, h2c->connection->log, 0,
                      "requested control frame is too large: %uz", length);
        return NULL;
    }
#endif

    frame->length = length;

    buf->last = ngx_http_v2_write_len_and_type(buf->pos, length, type);

    *buf->last++ = flags;

    buf->last = ngx_http_v2_write_sid(buf->last, sid);

    return frame;
}

static ngx_int_t
ngx_http_upstream_ntlm_httpv2_send_rst_stream(ngx_http_v2_connection_t *h2c, ngx_uint_t sid,
    ngx_uint_t status)
{
    ngx_buf_t                *buf;
    ngx_http_v2_out_frame_t  *frame;

    ngx_log_debug2(NGX_LOG_DEBUG_HTTP, h2c->connection->log, 0,
                   "http2 send RST_STREAM frame sid:%ui, status:%ui",
                   sid, status);

    frame = ngx_http_upstream_ntlm_httpv2_get_frame(h2c, NGX_HTTP_V2_RST_STREAM_SIZE,
                                  NGX_HTTP_V2_RST_STREAM_FRAME,
                                  NGX_HTTP_V2_NO_FLAG, sid);
    if (frame == NULL) {
        return NGX_ERROR;
    }

    buf = frame->first->buf;

    buf->last = ngx_http_v2_write_uint32(buf->last, status);

    ngx_http_v2_queue_blocked_frame(h2c, frame);

    return NGX_OK;
}

static ngx_int_t
ngx_http_upstream_ntlm_httpv2_send_goaway(ngx_http_v2_connection_t *h2c, ngx_uint_t status)
{
    ngx_buf_t                *buf;
    ngx_http_v2_out_frame_t  *frame;

    ngx_log_debug2(NGX_LOG_DEBUG_HTTP, h2c->connection->log, 0,
                   "http2 send GOAWAY frame: last sid %ui, error %ui",
                   h2c->last_sid, status);

    frame = ngx_http_upstream_ntlm_httpv2_get_frame(h2c, NGX_HTTP_V2_GOAWAY_SIZE,
                                  NGX_HTTP_V2_GOAWAY_FRAME,
                                  NGX_HTTP_V2_NO_FLAG, 0);
    if (frame == NULL) {
        return NGX_ERROR;
    }

    buf = frame->first->buf;

    buf->last = ngx_http_v2_write_sid(buf->last, h2c->last_sid);
    buf->last = ngx_http_v2_write_uint32(buf->last, status);

    ngx_http_v2_queue_blocked_frame(h2c, frame);

    return NGX_OK;
}

static ngx_int_t
ngx_http_upstream_ntlm_access_handler(ngx_http_request_t *r)
{
    ngx_http_v2_connection_t *h2c;

    /* Not an H2 stream, already handled, or no NTLM/Negotiate Authorization header */
    if (r->stream == NULL || r->header_sent || !ngx_http_upstream_ntlm_has_auth_header(r)) {
        return NGX_DECLINED;
    }

    h2c = r->stream->connection;

    ngx_log_debug0(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                   "ntlm: NTLM/Negotiate on HTTP/2, forcing client retry over HTTP/1.1");

    if (!h2c->connection->error && !h2c->goaway) {
        if (ngx_http_upstream_ntlm_httpv2_send_goaway(h2c, NGX_HTTP_V2_HTTP_1_1_REQUIRED)
            != NGX_ERROR)
        {
            h2c->goaway = 1;
        }
    }

    if (!r->stream->rst_sent && r->stream->node != NULL) {
        if (ngx_http_upstream_ntlm_httpv2_send_rst_stream(h2c, r->stream->node->id,
                                                          NGX_HTTP_V2_HTTP_1_1_REQUIRED) == NGX_OK)
        {
            r->stream->rst_sent = 1;
            r->stream->skip_data = 1;
        }
    }

    (void) ngx_http_v2_send_output_queue(h2c);

    /*
     * Return NGX_HTTP_CLOSE so ngx_http_core_generic_phase calls
     * ngx_http_finalize_request(r, NGX_HTTP_CLOSE) -> ngx_http_v2_close_stream(),
     * cleanly decrementing h2c->processing and freeing the stream/connection.
     */
    return NGX_HTTP_CLOSE;
}
#endif  /* NGX_HTTP_V2 */
