
/*
 * Copyright (C) OpenResty Inc.
 */


#include <ngx_config.h>
#include <ngx_core.h>
#include <ngx_stream.h>
#include "ddebug.h"
#include "ngx_stream_lua_common.h"
#include "ngx_stream_lua_request.h"
#include "ngx_stream_lua_util.h"
#include "ngx_stream_lua_contentby.h"
#include "ngx_stream_lua_prereadby.h"
#if (NGX_STREAM_LUA_HAVE_POLL)
#include <poll.h>
#endif
#if (NGX_FREEBSD && defined TCP_INFO && !defined POLLRDHUP)
#include <netinet/tcp_fsm.h>
#endif


static ngx_int_t ngx_stream_lua_set_write_handler(ngx_stream_lua_request_t *r);
static void ngx_stream_lua_writer(ngx_stream_lua_request_t *r);
static void ngx_stream_lua_request_pool_cleanup(void *data);


ngx_stream_lua_cleanup_t *
ngx_stream_lua_cleanup_add(ngx_stream_lua_request_t *r, size_t size)
{
    ngx_stream_lua_cleanup_t    *cln;
    ngx_stream_lua_ctx_t        *ctx;

    if (size == 0) {
        ctx = ngx_stream_lua_get_module_ctx(r, ngx_stream_lua_module);

        if (ctx != NULL && ctx->free_cleanup) {
            cln = ctx->free_cleanup;
            ctx->free_cleanup = cln->next;

            dd("reuse cleanup: %p", cln);

            ngx_log_debug1(NGX_LOG_DEBUG_STREAM, r->connection->log, 0,
                           "lua stream cleanup reuse: %p", cln);

            cln->handler = NULL;
            cln->next = r->cleanup;

            r->cleanup = cln;

            return cln;
        }
    }

    cln = ngx_palloc(r->pool, sizeof(ngx_stream_lua_cleanup_t));
    if (cln == NULL) {
        return NULL;
    }

    if (size) {
        cln->data = ngx_palloc(r->pool, size);
        if (cln->data == NULL) {
            return NULL;
        }

    } else {
        cln->data = NULL;
    }

    cln->handler = NULL;
    cln->next = r->cleanup;

    r->cleanup = cln;

    ngx_log_debug1(NGX_LOG_DEBUG_STREAM, r->connection->log, 0,
                   "stream cleanup add: %p", cln);

    return cln;
}


static void
ngx_stream_lua_request_pool_cleanup(void *data)
{
    ngx_stream_lua_request_t    *r = data;
    ngx_stream_lua_cleanup_t    *cln;

    if (r->abort_retry && r->abort_retry->timer_set) {
        ngx_del_timer(r->abort_retry);
    }

    cln = r->cleanup;
    r->cleanup = NULL;

    while (cln) {
        if (cln->handler) {
            cln->handler(cln->data);
        }

        cln = cln->next;
    }
}


ngx_stream_lua_request_t *
ngx_stream_lua_create_request(ngx_stream_session_t *s)
{
    ngx_pool_t                  *pool;
    ngx_stream_lua_request_t    *r;
    ngx_pool_cleanup_t          *cln;

#if 0
    pool = ngx_create_pool(NGX_DEFAULT_POOL_SIZE, s->connection->log);
    if (pool == NULL) {
        return NULL;
    }
#endif

    pool = s->connection->pool;

    r = ngx_pcalloc(pool, sizeof(ngx_stream_lua_request_t));
    if (r == NULL) {
        return NULL;
    }

    r->connection = s->connection;
    r->session = s;
    r->pool = pool;

    cln = ngx_pool_cleanup_add(pool, 0);
    if (cln == NULL) {
        return NULL;
    }

    cln->handler = ngx_stream_lua_request_pool_cleanup;
    cln->data = r;

    return r;
}


void
ngx_stream_lua_request_handler(ngx_event_t *ev)
{
    ngx_connection_t          *c;
    ngx_stream_session_t      *s;
    ngx_stream_lua_request_t  *r;
    ngx_stream_lua_ctx_t      *ctx;

    c = ev->data;
    s = c->data;

    if (ev->delayed && ev->timedout) {
        ev->delayed = 0;
        ev->timedout = 0;
    }

    ctx = ngx_stream_get_module_ctx(s, ngx_stream_lua_module);
    if (ctx == NULL) {
        return;
    }

    r = ctx->request;

    ngx_log_debug1(NGX_LOG_DEBUG_STREAM, c->log, 0,
                   "session run request: \"%p\"", r);

    if (ev->write) {
        r->write_event_handler(r);

    } else {
        r->read_event_handler(r);
    }
}


void
ngx_stream_lua_empty_handler(ngx_event_t *wev)
{
    ngx_log_debug0(NGX_LOG_DEBUG_STREAM, wev->log, 0,
                   "stream lua empty handler");
    return;
}


ngx_int_t
ngx_stream_lua_set_read_handler(ngx_stream_lua_request_t *r)
{
    ngx_uint_t                  flags;
    ngx_event_t                *rev;
    ngx_stream_lua_srv_conf_t  *lscf;

    lscf = ngx_stream_lua_get_module_srv_conf(r, ngx_stream_lua_module);
    if (!lscf->check_client_abort) {
        r->read_event_handler = ngx_stream_lua_block_reading;
        return NGX_OK;
    }

    r->read_event_handler = ngx_stream_lua_rd_check_broken_connection;
    rev = r->connection->read;

    if (!rev->active) {
        flags = (ngx_event_flags & NGX_USE_CLEAR_EVENT) ? NGX_CLEAR_EVENT
                                                        : NGX_LEVEL_EVENT;
        if (ngx_add_event(rev, NGX_READ_EVENT, flags) != NGX_OK) {
            return NGX_ERROR;
        }
    }

    if ((r->req_socket_canceled || r->downstream_read_closed) && rev->ready) {
        ngx_post_event(rev, &ngx_posted_events);
    }

    return NGX_OK;
}


static void
ngx_stream_lua_retry_abort_check(ngx_event_t *ev)
{
    ngx_stream_lua_request_t  *r = ev->data;

    if (r->connection->data == r->session
        && r->connection->read->handler == ngx_stream_lua_request_handler
        && r->read_event_handler == ngx_stream_lua_rd_check_broken_connection)
    {
        ngx_post_event(r->connection->read, &ngx_posted_events);
    }
}


static ngx_int_t
ngx_stream_lua_init_abort_retry(ngx_stream_lua_request_t *r)
{
    if (r->abort_retry == NULL) {
        r->abort_retry = ngx_pcalloc(r->pool, sizeof(ngx_event_t));
        if (r->abort_retry == NULL) {
            return NGX_ERROR;
        }

        r->abort_retry->handler = ngx_stream_lua_retry_abort_check;
        r->abort_retry->data = r;
        r->abort_retry->log = r->connection->log;
    }

    return NGX_OK;
}


#if (NGX_STREAM_SSL)
static void
ngx_stream_lua_canceled_handshake_handler(ngx_connection_t *c)
{
    c->read->handler = ngx_stream_lua_request_handler;
    c->write->handler = ngx_stream_lua_request_handler;
    if (!c->ssl->handshaked) {
        c->error = 1;
    }

    ngx_post_event(c->read, &ngx_posted_events);
}
#endif


void
ngx_stream_lua_cancel_req_socket(ngx_stream_lua_request_t *r)
{
    ngx_stream_lua_ctx_t       *ctx;
    ngx_stream_lua_srv_conf_t  *lscf;

    ctx = ngx_stream_lua_get_module_ctx(r, ngx_stream_lua_module);
    if (ctx == NULL || ctx->cleanup == NULL || r->cleanup == NULL) {
        return;
    }

#if (NGX_STREAM_SSL)
    if (r->connection->ssl && !r->connection->ssl->handshaked) {
        /* The TLS event handler may finish after the Lua waiter is gone. */
        r->connection->ssl->handler = ngx_stream_lua_canceled_handshake_handler;
    }
#endif

    lscf = ngx_stream_lua_get_module_srv_conf(r, ngx_stream_lua_module);
    if (lscf->check_client_abort) {
        r->req_socket_canceled = 1;
        if (ngx_stream_lua_init_abort_retry(r) != NGX_OK) {
            r->connection->error = 1;
            return;
        }
    }

    if (ngx_stream_lua_set_read_handler(r) != NGX_OK) {
        r->connection->error = 1;
    }
}


static ngx_uint_t
ngx_stream_lua_socket_hangup(ngx_connection_t *c)
{
#if ((NGX_FREEBSD || NGX_LINUX) && defined TCP_INFO && !defined POLLRDHUP)
    socklen_t        len;
    struct tcp_info  ti;
#endif
#if (NGX_STREAM_LUA_HAVE_POLL || (NGX_WIN32 && NGX_HAVE_POLL))
    int              n;
    short            hangup;
    struct pollfd    pfd;

    pfd.fd = c->fd;
#ifdef POLLRDHUP
    hangup = POLLRDHUP;
#elif defined NGX_STREAM_LUA_KERNEL_POLLRDHUP
    hangup = NGX_STREAM_LUA_KERNEL_POLLRDHUP;
#else
    hangup = 0;
#endif
    pfd.events = POLLIN | hangup;
    hangup |= POLLERR | POLLHUP | POLLNVAL;
#if (NGX_WIN32)
#if (NGX_LOAD_WSAPOLL)
    n = ngx_have_wsapoll ? WSAPoll(&pfd, 1, 0) : 0;
#else
    n = WSAPoll(&pfd, 1, 0);
#endif
#else
    n = poll(&pfd, 1, 0);
#endif
    if (n > 0 && (pfd.revents & hangup)) {
        return 1;
    }
#endif

#if ((NGX_FREEBSD || NGX_LINUX) && defined TCP_INFO && !defined POLLRDHUP)
    /* FIN can appear as ordinary readability while more data is queued. */
    if (c->sockaddr->sa_family != AF_UNIX) {
        len = sizeof(ti);
        if (getsockopt(c->fd, IPPROTO_TCP, TCP_INFO, &ti, &len) == 0) {
#if (NGX_FREEBSD)
            return ti.tcpi_state == TCPS_CLOSE_WAIT
                   || ti.tcpi_state == TCPS_CLOSED;
#else
            return ti.tcpi_state == TCP_CLOSE_WAIT
                   || ti.tcpi_state == TCP_CLOSE;
#endif
        }
    }
#endif

    return 0;
}


static ngx_uint_t
ngx_stream_lua_has_pending_eof(void)
{
    if (!(ngx_event_flags & NGX_USE_CLEAR_EVENT)) {
        return 0;
    }

#if (NGX_HAVE_KQUEUE)
    if (ngx_event_flags & NGX_USE_KQUEUE_EVENT) {
        return 1;
    }
#endif
#if (NGX_HAVE_EPOLLRDHUP && nginx_version >= 1011000)
    if ((ngx_event_flags & NGX_USE_EPOLL_EVENT) && ngx_use_epoll_rdhup) {
        return 1;
    }
#endif

    return 0;
}


ngx_uint_t
ngx_stream_lua_preread_can_peek(ngx_stream_session_t *s)
{
#if (NGX_STREAM_LUA_HAVE_PREREAD_PEEK)
#if (NGX_STREAM_SSL)
    if (s->connection->ssl) {
        return 0;
    }
#endif

    return ngx_stream_lua_has_pending_eof();
#else
    return 0;
#endif
}


static ngx_uint_t
ngx_stream_lua_preread_needs_peek(ngx_stream_session_t *s)
{
    /* The core can discard the buffer after a subsequent preread handler
     * peeks. Leave its input in the socket in that case. */
    return ngx_stream_lua_has_next_preread(s)
           && ngx_stream_lua_preread_can_peek(s);
}


/* Detect a disconnect without consuming queued downstream input. */
static ngx_int_t
ngx_stream_lua_wait_for_hangup(ngx_stream_lua_request_t *r)
{
    char               byte;
    ssize_t            n;
    ngx_connection_t  *c = r->connection;

    if (c->read->pending_eof) {
        c->read->ready = 1;
        return NGX_ERROR;
    }

    if (c->read->error) {
        return NGX_ERROR;
    }

    n = recv(c->fd, &byte, 1, MSG_PEEK);
#ifdef NGX_EINTR
    if (n == -1 && ngx_socket_errno == NGX_EINTR) {
        ngx_post_event(c->read, &ngx_posted_events);
        return NGX_OK;
    }
#endif
    if (n == 0 || (n == -1 && ngx_socket_errno != NGX_EAGAIN)) {
        return NGX_ERROR;
    }

    if (n == -1) {
        c->read->ready = 0;
        if (ngx_handle_read_event(c->read, 0) != NGX_OK) {
            return NGX_STREAM_INTERNAL_SERVER_ERROR;
        }

#if (NGX_STREAM_SSL)
        /* The transport is drained, but SSL_read() may still return data
         * from the record that filled the preread buffer. */
        if (c->ssl) {
            c->read->ready = 1;
        }
#endif
        return NGX_OK;
    }

    c->read->ready = 1;
    if (ngx_stream_lua_has_pending_eof()) {
        return NGX_OK;
    }

    if (ngx_stream_lua_socket_hangup(c)) {
        return NGX_ERROR;
    }

    if (ngx_stream_lua_init_abort_retry(r) != NGX_OK) {
        return NGX_STREAM_INTERNAL_SERVER_ERROR;
    }

    if (ngx_handle_read_event(c->read, 0) != NGX_OK) {
        return NGX_STREAM_INTERNAL_SERVER_ERROR;
    }

    ngx_add_timer(r->abort_retry, 100);
    return NGX_OK;
}


#if (NGX_STREAM_SSL)
static ngx_int_t
ngx_stream_lua_peek_tls(ngx_stream_lua_request_t *r)
{
    int                n, sslerr;
    u_char             byte;
    ngx_connection_t  *c = r->connection;

    ERR_clear_error();
    n = SSL_peek(c->ssl->connection, &byte, 1);
    if (n > 0) {
        /* The application can read the record even if the fd is drained. */
        return ngx_stream_lua_wait_for_hangup(r);
    }

    sslerr = SSL_get_error(c->ssl->connection, n);
    switch (sslerr) {

    case SSL_ERROR_WANT_READ:
        c->read->ready = 0;
        break;

    case SSL_ERROR_WANT_WRITE:
        /* Leave the application's write handler in place. */
        if (ngx_stream_lua_init_abort_retry(r) != NGX_OK) {
            return NGX_STREAM_INTERNAL_SERVER_ERROR;
        }

        ngx_add_timer(r->abort_retry, 100);
        c->read->ready = 1;
        break;

    default:
        if (sslerr == SSL_ERROR_ZERO_RETURN
            || (sslerr == SSL_ERROR_SYSCALL && n == 0 && !ERR_peek_error()))
        {
            c->ssl->last = NGX_DONE;
            c->read->eof = 1;

        } else {
            c->ssl->no_wait_shutdown = 1;
            c->ssl->no_send_shutdown = 1;
            c->ssl->last = NGX_ERROR;
            c->read->error = 1;
            ngx_ssl_error(NGX_LOG_INFO, c->log,
                          sslerr == SSL_ERROR_SYSCALL ? ngx_errno : 0,
                          "SSL_peek() failed");
        }

        return NGX_ERROR;
    }

    if (ngx_handle_read_event(c->read, 0) != NGX_OK) {
        return NGX_STREAM_INTERNAL_SERVER_ERROR;
    }

    return NGX_OK;
}
#endif


ngx_int_t
ngx_stream_lua_check_closed_socket(ngx_stream_lua_request_t *r)
{
    u_char                       buf[4096], *dst;
    size_t                       size, budget;
    ngx_int_t                    rc;
    ngx_uint_t                   read_input;
    ssize_t                      n;
    ngx_buf_t                   *preread;
    ngx_connection_t            *c;
    ngx_stream_lua_ctx_t        *ctx;
    ngx_stream_core_srv_conf_t  *cscf;
    ngx_stream_lua_srv_conf_t   *lscf;

    c = r->connection;
    ctx = ngx_stream_lua_get_module_ctx(r, ngx_stream_lua_module);

    read_input = r->req_socket_canceled;
#if (NGX_STREAM_SSL)
    if (c->ssl && r->downstream_read_closed) {
        read_input = 1;
    }
#endif

    /* A direct pass needs an empty buffer. For SNI routing, follow the
     * core's peek or buffer decision just as the next preread handler will. */
    lscf = ngx_stream_lua_get_module_srv_conf(r, ngx_stream_lua_module);
    if (!ctx->entered_content_phase && lscf->pass_connection) {
        read_input = 0;
    }

    preread = NULL;
    if (read_input && !ctx->entered_content_phase
        && !ngx_stream_lua_preread_needs_peek(r->session))
    {
        if (c->buffer == NULL) {
            cscf = ngx_stream_get_module_srv_conf(r->session,
                                                  ngx_stream_core_module);
            c->buffer = ngx_create_temp_buf(c->pool, cscf->preread_buffer_size);
            if (c->buffer == NULL) {
                return NGX_STREAM_INTERNAL_SERVER_ERROR;
            }
        }

        preread = c->buffer;
    }

    budget = 16 * sizeof(buf);
    while (!(c->error || c->read->eof || c->read->error)) {
        if (preread && preread->last == preread->end
            && preread->pos != preread->start)
        {
            size = preread->last - preread->pos;
            preread->last = ngx_movemem(preread->start, preread->pos, size);
            preread->pos = preread->start;
#if (NGX_STREAM_LUA_HAVE_PREREAD_PEEK)
            r->preread_buf = preread;
            r->preread_last = preread->last;
#endif
        }

        if (read_input && ctx->entered_content_phase) {
            dst = buf;
            size = sizeof(buf);

        } else if (preread && preread->last < preread->end) {
            dst = preread->last;
            size = preread->end - dst;

        } else {
#if (NGX_STREAM_SSL)
            if (!read_input && c->ssl && c->ssl->handshaked) {
                rc = ngx_stream_lua_peek_tls(r);

            } else
#endif
            {
                rc = ngx_stream_lua_wait_for_hangup(r);
            }

            if (rc == NGX_ERROR) {
                break;
            }

            return rc;
        }

        size = ngx_min(size, budget);
        n = c->recv(c, dst, size);
        if (n == NGX_AGAIN) {
            goto rearm;
        }

        if (n <= 0) {
            break;
        }

        r->session->received += n;
        if (preread) {
            preread->last += n;
#if (NGX_STREAM_LUA_HAVE_PREREAD_PEEK)
            r->preread_buf = preread;
            r->preread_last = preread->last;
#endif
        }

        if (!c->read->ready) {
            goto rearm;
        }

        budget -= n;
        if (budget == 0) {
            if (ngx_stream_lua_init_abort_retry(r) != NGX_OK) {
                return NGX_STREAM_INTERNAL_SERVER_ERROR;
            }

            ngx_add_timer(r->abort_retry, 0);
            return NGX_OK;
        }
    }

    /* A pending FIN can have unread data ahead of it. The connection
     * reader owns read->eof, which proxy_pass uses to close the upstream. */
    if ((ngx_event_flags & NGX_USE_LEVEL_EVENT) && c->read->active) {
        if (ngx_del_event(c->read, NGX_READ_EVENT, 0) != NGX_OK) {
            return NGX_STREAM_INTERNAL_SERVER_ERROR;
        }
    }

    ngx_log_error(NGX_LOG_INFO, c->log, 0,
                  "stream client prematurely closed connection");
    return NGX_ERROR;

rearm:

    if (ngx_handle_read_event(c->read, 0) != NGX_OK) {
        return NGX_STREAM_INTERNAL_SERVER_ERROR;
    }

    return NGX_OK;
}


void
ngx_stream_lua_block_reading(ngx_stream_lua_request_t *r)
{
    ngx_log_debug0(NGX_LOG_DEBUG_STREAM, r->connection->log, 0,
                   "stream reading blocked");

    /* aio does not call this handler */

    if ((ngx_event_flags & NGX_USE_LEVEL_EVENT)
        && r->connection->read->active)
    {
        if (ngx_del_event(r->connection->read, NGX_READ_EVENT, 0) != NGX_OK) {
            ngx_stream_lua_finalize_real_request(r,
                                              NGX_STREAM_INTERNAL_SERVER_ERROR);
        }
    }
}


void
ngx_stream_lua_finalize_real_request(ngx_stream_lua_request_t *r, ngx_int_t rc)
{
#if 0
    ngx_pool_t                *pool;
#endif
    ngx_stream_session_t      *s;

    ngx_log_debug1(NGX_LOG_DEBUG_STREAM, r->connection->log, 0,
                   "finalize stream request: %i", rc);

    s = r->session;

    if (rc == NGX_ERROR) {
        rc = NGX_STREAM_INTERNAL_SERVER_ERROR;
    }

    if (rc == NGX_DONE) {
        return;
    }

    if (rc == NGX_OK) {
        rc = NGX_STREAM_OK;
    }

    if (r->connection->buffered && !r->connection->error
        && r->write_event_handler != ngx_stream_lua_writer)
    {
        r->finalize_rc = rc;

        if (ngx_stream_lua_set_write_handler(r) != NGX_OK) {
            goto done;
        }

        return;
    }

done:

#if 0
    pool = r->pool;
    r->pool = NULL;

    ngx_destroy_pool(pool);
#endif

    ngx_stream_finalize_session(s, rc);
    return;
}


void
ngx_stream_lua_request_empty_handler(ngx_stream_lua_request_t *r)
{
    ngx_log_debug0(NGX_LOG_DEBUG_STREAM, r->connection->log, 0,
                   "stream request empty handler");

    return;
}


static void
ngx_stream_lua_writer(ngx_stream_lua_request_t *r)
{
    ngx_int_t                    rc;
    ngx_event_t                 *wev;
    ngx_connection_t            *c;
    ngx_stream_lua_srv_conf_t   *lscf;

    c = r->connection;
    wev = c->write;

    ngx_log_debug0(NGX_LOG_DEBUG_STREAM, wev->log, 0,
                   "stream writer handler");

    lscf = ngx_stream_lua_get_module_srv_conf(r, ngx_stream_lua_module);

    if (wev->timedout) {
        ngx_log_error(NGX_LOG_INFO, c->log, NGX_ETIMEDOUT,
                      "client timed out");
        c->timedout = 1;

        ngx_stream_lua_finalize_real_request(r, NGX_ERROR);
        return;
    }

    rc = ngx_stream_top_filter(r->session, NULL, 1);

    ngx_log_debug1(NGX_LOG_DEBUG_STREAM, c->log, 0,
                   "stream writer output filter: %i", rc);

    if (rc == NGX_ERROR) {
        ngx_stream_lua_finalize_real_request(r, rc);
        return;
    }

    if (c->buffered) {
        if (!wev->delayed) {
            ngx_add_timer(wev, lscf->send_timeout);
        }

        if (ngx_handle_write_event(wev, lscf->send_lowat) != NGX_OK) {
            ngx_stream_lua_finalize_real_request(r, NGX_ERROR);
        }

        return;
    }

    ngx_log_debug0(NGX_LOG_DEBUG_STREAM, wev->log, 0,
                   "stream writer done");

    r->write_event_handler = ngx_stream_lua_request_empty_handler;

    ngx_stream_lua_finalize_real_request(r, r->finalize_rc);
}


static ngx_int_t
ngx_stream_lua_set_write_handler(ngx_stream_lua_request_t *r)
{
    ngx_event_t                 *wev;
    ngx_stream_lua_srv_conf_t   *lscf;

    r->read_event_handler = ngx_stream_lua_block_reading;
    r->write_event_handler = ngx_stream_lua_writer;

    wev = r->connection->write;

    if (wev->ready && wev->delayed) {
        return NGX_OK;
    }

    lscf = ngx_stream_lua_get_module_srv_conf(r, ngx_stream_lua_module);
    if (!wev->delayed) {
        ngx_add_timer(wev, lscf->send_timeout);
    }

    if (ngx_handle_write_event(wev, lscf->send_lowat) != NGX_OK) {
        return NGX_ERROR;
    }

    /* TLS can have buffered output while the socket is already writable. */
    if (wev->ready) {
        ngx_post_event(wev, &ngx_posted_events);
    }

    return NGX_OK;
}


void
ngx_stream_lua_core_run_phases(ngx_stream_lua_request_t *r)
{
    ngx_stream_session_t      *s;

    s = r->session;

    ngx_log_debug1(NGX_LOG_DEBUG_STREAM, r->connection->log, 0,
                   "lua session run phases: \"%p\"", r);

    ngx_stream_core_run_phases(s);
}
