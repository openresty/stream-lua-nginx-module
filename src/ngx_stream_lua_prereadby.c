
/*
 * Copyright (C) OpenResty Inc.
 */


#ifndef DDEBUG
#define DDEBUG 0
#endif
#include "ddebug.h"


#include <nginx.h>
#include "ngx_stream_lua_prereadby.h"
#include "ngx_stream_lua_socket_tcp.h"
#include "ngx_stream_lua_util.h"
#include "ngx_stream_lua_exception.h"
#include "ngx_stream_lua_cache.h"


static ngx_int_t ngx_stream_lua_preread_by_chunk(lua_State *L,
    ngx_stream_lua_request_t *r);


typedef struct {
    ngx_stream_handler_pt    handler;
    off_t                    buffered;
} ngx_stream_lua_preread_call_t;


/* The core invokes its handler synchronously after each successful read. */
static ngx_stream_lua_preread_call_t  *ngx_stream_lua_preread_call;


static ngx_int_t
ngx_stream_lua_account_preread(ngx_stream_session_t *s)
{
    off_t                           buffered;
    ngx_int_t                       rc;
    ngx_connection_t               *c;
    ngx_stream_lua_preread_call_t  *call;

    c = s->connection;
    call = ngx_stream_lua_preread_call;
    buffered = c->buffer ? ngx_buf_size(c->buffer) : 0;

    if (buffered > call->buffered && !ngx_stream_lua_preread_can_peek(s)) {
        s->received += buffered - call->buffered;
    }

    rc = call->handler(s);
    if (rc == NGX_AGAIN) {
        /* The handler may have consumed, compacted, or replaced the buffer. */
        call->buffered = c->buffer ? ngx_buf_size(c->buffer) : 0;
    }

    return rc;
}


/* The core resets last to pos after MSG_PEEK. Keep the owned prefix
 * available across retries and to the eventual content handler. */
static ngx_int_t
ngx_stream_lua_preread_phase(ngx_stream_session_t *s,
    ngx_stream_phase_handler_t *ph)
{
    ngx_int_t                       rc;
    ngx_atomic_uint_t               number;
    ngx_connection_t               *c;
    ngx_stream_lua_ctx_t           *ctx;
    ngx_stream_lua_request_t       *r;
    ngx_stream_phase_handler_t      phase;
    ngx_stream_lua_preread_call_t   call, *previous;

    c = s->connection;
    ctx = ngx_stream_get_module_ctx(s, ngx_stream_lua_module);
    if (c->type != SOCK_STREAM
        || (ph->handler != ngx_stream_lua_preread_handler
            && (ctx == NULL || !ctx->entered_preread_phase)))
    {
        return ngx_stream_core_preread_phase(s, ph);
    }

    number = c->number;
    phase = *ph;
    call.handler = ph->handler;
    call.buffered = c->buffer ? ngx_buf_size(c->buffer) : 0;
    phase.handler = ngx_stream_lua_account_preread;

    /* A handler can run nested phases before returning to this call. */
    previous = ngx_stream_lua_preread_call;
    ngx_stream_lua_preread_call = &call;
    rc = ngx_stream_core_preread_phase(s, &phase);
    ngx_stream_lua_preread_call = previous;

    if (c->fd == (ngx_socket_t) -1 || c->destroyed || c->number != number
        || c->data != s)
    {
        return rc;
    }

    ctx = ngx_stream_get_module_ctx(s, ngx_stream_lua_module);
    if (ctx == NULL || ctx->request == NULL) {
        return rc;
    }

    r = ctx->request;

#if (NGX_STREAM_LUA_HAVE_PREREAD_PEEK)
    if (r->preread_buf && c->buffer == r->preread_buf
        && c->buffer->last < r->preread_last)
    {
        c->buffer->last = r->preread_last;
    }
#endif

    if (rc == NGX_AGAIN && call.handler == ngx_stream_lua_preread_handler
        && ngx_stream_lua_socket_handoff(r, ctx->downstream) != NGX_OK)
    {
        ngx_stream_finalize_session(s, NGX_STREAM_INTERNAL_SERVER_ERROR);
        return NGX_OK;
    }

    return rc;
}


void
ngx_stream_lua_init_preread_phases(ngx_cycle_t *cycle)
{
    ngx_stream_phase_handler_t   *ph;
    ngx_stream_core_main_conf_t  *cmcf;

    cmcf = ngx_stream_cycle_get_module_main_conf(cycle, ngx_stream_core_module);
    for (ph = cmcf->phase_engine.handlers; ph->checker; ph++) {
        if (ph->checker == ngx_stream_core_preread_phase) {
            ph->checker = ngx_stream_lua_preread_phase;
        }
    }
}


static ngx_uint_t
ngx_stream_lua_preread_may_pass(ngx_stream_session_t *s,
    ngx_stream_lua_srv_conf_t *lscf)
{
#if (nginx_version >= 1025005 && !(freenginx))
    socklen_t                    socklen;
    ngx_uint_t                   i;
    ngx_addr_t                  *addrs;
    struct sockaddr             *sa;
    ngx_connection_t            *c;
    ngx_stream_port_t           *port;
    ngx_stream_virtual_names_t  *wildcard;

    if (lscf->pass_connection || lscf->pass_addrs == NULL
        || s->virtual_names == NULL || !ngx_stream_lua_has_next_preread(s))
    {
        return lscf->pass_connection;
    }

    c = s->connection;
    sa = c->listening->sockaddr;
    socklen = c->listening->socklen;
    port = c->listening->servers;

    if (port->naddrs > 1) {
        /* One wildcard socket also accepts for implicit exact addresses.
         * The core selected a distinct name table for each address. */
        i = port->naddrs - 1;
#if (NGX_HAVE_INET6)
        if (sa->sa_family == AF_INET6) {
            wildcard = ((ngx_stream_in6_addr_t *) port->addrs)[i]
                       .conf.virtual_names;

        } else
#endif
        {
            wildcard = ((ngx_stream_in_addr_t *) port->addrs)[i]
                       .conf.virtual_names;
        }

        if (s->virtual_names != wildcard) {
            sa = c->local_sockaddr;
            socklen = c->local_socklen;
        }
    }

    addrs = lscf->pass_addrs->elts;
    for (i = 0; i < lscf->pass_addrs->nelts; i++) {
        if (ngx_cmp_sockaddr(sa, socklen, addrs[i].sockaddr,
                             addrs[i].socklen, 1) == NGX_OK)
        {
            return 1;
        }
    }
#endif

    return lscf->pass_connection;
}


ngx_int_t
ngx_stream_lua_preread_handler(ngx_stream_session_t *s)
{
    off_t                         buffered;
    ngx_int_t                     rc;
    ngx_stream_lua_ctx_t         *ctx;
    ngx_stream_lua_srv_conf_t    *lscf;
    ngx_stream_lua_main_conf_t   *lmcf;
    ngx_stream_lua_request_t     *r;

    ngx_log_debug0(NGX_LOG_DEBUG_STREAM, s->connection->log, 0,
                   "lua preread handler");

    lmcf = ngx_stream_get_module_main_conf(s, ngx_stream_lua_module);

    if (!lmcf->postponed_to_preread_phase_end) {
        ngx_stream_core_main_conf_t       *cmcf;
        ngx_stream_phase_handler_t         tmp;
        ngx_stream_phase_handler_t        *ph;
        ngx_stream_phase_handler_t        *cur_ph;
        ngx_stream_phase_handler_t        *last_ph;

        lmcf->postponed_to_preread_phase_end = 1;

        cmcf = ngx_stream_get_module_main_conf(s, ngx_stream_core_module);

        ph = cmcf->phase_engine.handlers;
        cur_ph = &ph[s->phase_handler];
        last_ph = &ph[cur_ph->next - 1];

        if (cur_ph < last_ph) {
            tmp      = *cur_ph;

            ngx_memmove(cur_ph, cur_ph + 1, (last_ph - cur_ph)
                        * sizeof (ngx_stream_phase_handler_t));

            *last_ph = tmp;

            s->phase_handler--; /* redo the current ph */

            return NGX_DECLINED;
        }
    }

    lscf = ngx_stream_get_module_srv_conf(s, ngx_stream_lua_module);

    if (lscf->preread_handler == NULL) {
        ngx_log_debug0(NGX_LOG_DEBUG_STREAM, s->connection->log, 0,
                       "no preread handler found");
        return NGX_DECLINED;
    }

    ctx = ngx_stream_get_module_ctx(s, ngx_stream_lua_module);

    dd("ctx = %p", ctx);

    if (ctx == NULL) {
        ctx = ngx_stream_lua_create_ctx(s);
        if (ctx == NULL) {
            return NGX_STREAM_INTERNAL_SERVER_ERROR;
        }
    }

    r = ctx->request;

    dd("entered? %d", (int) ctx->entered_preread_phase);

    if (ctx->entered_preread_phase) {
        dd("calling wev handler");
        rc = ctx->resume_handler(r);
        dd("wev handler returns %d", (int) rc);

        if (rc == NGX_ERROR || rc > NGX_OK) {
            ngx_stream_lua_finalize_request(ctx->request, rc);
            return NGX_DONE;
        }

        if (rc == NGX_DONE && ctx->peek_needs_more_data) {
            return NGX_AGAIN;
        }

        if (rc == NGX_OK || rc == NGX_DONE) {
            return rc;
        }

        return NGX_DECLINED;
    }

    /* Earlier native phases may have buffered input before selecting this
     * server by SNI. The core already counts input present at accept. */
    if (r->connection->type == SOCK_STREAM && r->connection->buffer) {
        buffered = ngx_buf_size(r->connection->buffer);
        s->received = ngx_max(s->received, buffered);
    }

    r->connection->read->handler = ngx_stream_lua_request_handler;
    r->connection->write->handler = ngx_stream_lua_request_handler;

    r->preread_may_pass = ngx_stream_lua_preread_may_pass(s, lscf);

    dd("calling preread handler");
    rc = lscf->preread_handler(r);

    if (rc == NGX_ERROR || rc > NGX_OK) {
        ngx_stream_lua_finalize_request(ctx->request, rc);
        return NGX_DONE;
    }

    return rc;
}


ngx_int_t
ngx_stream_lua_preread_handler_inline(ngx_stream_lua_request_t *r)
{
    ngx_int_t                    rc;
    lua_State                   *L;
    ngx_stream_lua_srv_conf_t   *lscf;

    lscf = ngx_stream_lua_get_module_srv_conf(r, ngx_stream_lua_module);

    L = ngx_stream_lua_get_lua_vm(r, NULL);

    /*  load Lua inline script (w/ cache) sp = 1 */
    rc = ngx_stream_lua_cache_loadbuffer(r->connection->log, L,
                                         lscf->preread_src.value.data,
                                         lscf->preread_src.value.len,
                                         lscf->preread_src_key,
                                         (const char *)
                                         lscf->preread_chunkname);

    if (rc != NGX_OK) {
        return NGX_STREAM_INTERNAL_SERVER_ERROR;
    }

    return ngx_stream_lua_preread_by_chunk(L, r);
}


ngx_int_t
ngx_stream_lua_preread_handler_file(ngx_stream_lua_request_t *r)
{
    u_char                      *script_path;
    ngx_int_t                    rc;
    ngx_str_t                    eval_src;
    lua_State                   *L;
    ngx_stream_lua_srv_conf_t   *lscf;

    lscf = ngx_stream_lua_get_module_srv_conf(r, ngx_stream_lua_module);

    /* Eval nginx variables in code path string first */
    if (ngx_stream_complex_value(r->session, &lscf->preread_src, &eval_src)
        != NGX_OK)
    {
        return NGX_ERROR;
    }

    script_path = ngx_stream_lua_rebase_path(r->pool, eval_src.data,
                                             eval_src.len);

    if (script_path == NULL) {
        return NGX_ERROR;
    }

    L = ngx_stream_lua_get_lua_vm(r, NULL);

    /*  load Lua script file (w/ cache)        sp = 1 */
    rc = ngx_stream_lua_cache_loadfile(r->connection->log, L, script_path,
                                       lscf->preread_src_key);
    if (rc != NGX_OK) {
        return rc;
    }

    /*  make sure we have a valid code chunk */
    ngx_stream_lua_assert(lua_isfunction(L, -1));

    return ngx_stream_lua_preread_by_chunk(L, r);
}


static ngx_int_t
ngx_stream_lua_preread_by_chunk(lua_State *L, ngx_stream_lua_request_t *r)
{
    int                          co_ref;
    ngx_int_t                    rc;
    lua_State                   *co;
    ngx_connection_t            *c;
    ngx_stream_lua_ctx_t        *ctx;
    ngx_stream_lua_cleanup_t    *cln;

    /*  {{{ new coroutine to handle request */
    co = ngx_stream_lua_new_thread(r, L, &co_ref);

    if (co == NULL) {
        ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                      "lua: failed to create new coroutine "
                      "to handle request");

        return NGX_STREAM_INTERNAL_SERVER_ERROR;
    }

    /*  move code closure to new coroutine */
    lua_xmove(L, co, 1);

#ifndef OPENRESTY_LUAJIT
    /*  set closure's env table to new coroutine's globals table */
    ngx_stream_lua_get_globals_table(co);
    lua_setfenv(co, -2);
#endif

    /*  save nginx request in coroutine globals table */
    ngx_stream_lua_set_req(co, r);

    /*  {{{ initialize request context */
    ctx = ngx_stream_lua_get_module_ctx(r, ngx_stream_lua_module);

    dd("ctx = %p", ctx);

    if (ctx == NULL) {
        return NGX_ERROR;
    }

    ngx_stream_lua_reset_ctx(r, L, ctx);

    ctx->entered_preread_phase = 1;

    ctx->cur_co_ctx = &ctx->entry_co_ctx;
    ctx->cur_co_ctx->co = co;
    ctx->cur_co_ctx->co_ref = co_ref;
#ifdef NGX_LUA_USE_ASSERT
    ctx->cur_co_ctx->co_top = 1;
#endif

    ngx_stream_lua_attach_co_ctx_to_L(co, ctx->cur_co_ctx);

    /*  }}} */

    /*  {{{ register request cleanup hooks */
    if (ctx->cleanup == NULL) {
        cln = ngx_stream_lua_cleanup_add(r, 0);
        if (cln == NULL) {
            return NGX_STREAM_INTERNAL_SERVER_ERROR;
        }

        cln->handler = ngx_stream_lua_request_cleanup_handler;
        cln->data = ctx;
        ctx->cleanup = &cln->handler;
    }
    /*  }}} */

    ctx->context = NGX_STREAM_LUA_CONTEXT_PREREAD;

    if (ngx_stream_lua_set_read_handler(r) != NGX_OK) {
        return NGX_ERROR;
    }

    rc = ngx_stream_lua_run_thread(L, r, ctx, 0);

    ngx_log_debug1(NGX_LOG_DEBUG_STREAM, r->connection->log, 0,
                   "preread run thread returned %d", (int) rc);

    if (rc == NGX_ERROR || rc > NGX_OK) {
        return rc;
    }

    c = r->connection;

    if (rc == NGX_AGAIN) {
        rc = ngx_stream_lua_run_posted_threads(c, L, r, ctx, 0);

        if (rc == NGX_DONE && ctx->peek_needs_more_data) {
            return NGX_AGAIN;
        }

        if (rc == NGX_ERROR || rc == NGX_DONE || rc > NGX_OK) {
            return rc;
        }

        if (rc != NGX_OK) {
            return NGX_DECLINED;
        }

    } else if (rc == NGX_DONE) {
        ngx_stream_lua_finalize_request(r, NGX_DONE);

        rc = ngx_stream_lua_run_posted_threads(c, L, r, ctx, 0);

        if (rc == NGX_ERROR || rc == NGX_DONE || rc > NGX_OK) {
            return rc;
        }

        if (rc != NGX_OK) {
            return NGX_DECLINED;
        }
    }

#if 1
    if (rc == NGX_OK) {
        return NGX_OK;
    }
#endif

    return NGX_DECLINED;
}

/* vi:set ft=c ts=4 sw=4 et fdm=marker: */
