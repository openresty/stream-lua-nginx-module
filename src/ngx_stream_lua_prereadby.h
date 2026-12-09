
/*
 * Copyright (C) OpenResty Inc.
 */


#ifndef _NGX_STREAM_LUA_PREREAD_H_INCLUDED_
#define _NGX_STREAM_LUA_PREREAD_H_INCLUDED_


#include "ngx_stream_lua_common.h"


static ngx_inline ngx_uint_t
ngx_stream_lua_has_next_preread(ngx_stream_session_t *s)
{
    ngx_stream_phase_handler_t   *ph;
    ngx_stream_core_main_conf_t  *cmcf;

    cmcf = ngx_stream_get_module_main_conf(s, ngx_stream_core_module);
    ph = &cmcf->phase_engine.handlers[s->phase_handler];
    return (ngx_uint_t) (s->phase_handler + 1) < ph->next;
}


void ngx_stream_lua_init_preread_phases(ngx_cycle_t *cycle);
ngx_int_t ngx_stream_lua_preread_handler(ngx_stream_session_t *s);
ngx_int_t ngx_stream_lua_preread_handler_inline(ngx_stream_lua_request_t *r);
ngx_int_t ngx_stream_lua_preread_handler_file(ngx_stream_lua_request_t *r);


#endif /* _NGX_STREAM_LUA_PREREAD_H_INCLUDED_ */

/* vi:set ft=c ts=4 sw=4 et fdm=marker: */
