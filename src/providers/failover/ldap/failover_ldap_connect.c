/*
    Copyright (C) 2025 Red Hat

    This program is free software; you can redistribute it and/or modify
    it under the terms of the GNU General Public License as published by
    the Free Software Foundation; either version 3 of the License, or
    (at your option) any later version.

    This program is distributed in the hope that it will be useful,
    but WITHOUT ANY WARRANTY; without even the implied warranty of
    MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
    GNU General Public License for more details.

    You should have received a copy of the GNU General Public License
    along with this program.  If not, see <http://www.gnu.org/licenses/>.
*/

#include <talloc.h>
#include <tevent.h>
#include <time.h>
#include <errno.h>

#include "config.h"
#include "providers/failover/failover.h"
#include "providers/failover/failover_transaction.h"
#include "providers/failover/failover_server.h"
#include "providers/failover/failover_vtable.h"
#include "providers/failover/ldap/failover_ldap.h"
#include "providers/ldap/sdap_async_private.h"
#include "util/util.h"

struct sss_failover_ldap_connect_state {
    struct tevent_context *ev;
    struct sss_failover_ctx *fctx;
    int op_timeout;
    int idle_timeout;

    struct sss_failover_ldap_connection *connection;
};

static int
sss_failover_ldap_connection_destructor(struct sss_failover_ldap_connection *conn)
{
    /* This will trigger sdap_handle destructor and terminates the connection. */
    talloc_zfree(conn->sh);

    return 0;
}

static void
sss_failover_ldap_connection_expired(struct tevent_context *ev,
                                     struct tevent_timer *te,
                                     struct timeval current_time,
                                     void *pvt)
{
    struct sss_failover_ldap_connection *connection;

    connection = talloc_get_type(pvt, struct sss_failover_ldap_connection);

    DEBUG(SSSDBG_TRACE_FUNC, "Connection %p to server %s expired\n", connection,
          connection->server->name);

    /* Remove connection from the failover context. This will force failover to
     * reconnect and terminate the connection when all references to it are
     * dropped. */
    sss_failover_connection_remove(connection->fctx, connection);
}

static errno_t
sss_failover_ldap_connection_setup_expiration(
    struct tevent_context *ev,
    struct sss_failover_ldap_connection *connection,
    time_t expire_time,
    int op_timeout)
{
    struct tevent_timer *te;
    struct timeval tv = {0};
    time_t schedule;

    /* Expiration is disabled. */
    if (expire_time <= 0) {
        connection->expire_time = 0;
        return EOK;
    }

    schedule = expire_time - op_timeout;
    if (schedule <= time(NULL)) {
        schedule = time(NULL) + op_timeout + 60;
        DEBUG(SSSDBG_IMPORTANT_INFO,
              "The connection expiration time is too small to handle long "
              "operations, using %d seconds\n",
              op_timeout + 60);
    }

    connection->expire_time = schedule;
    tv.tv_sec = schedule;

    te = tevent_add_timer(ev, connection, tv,
                          sss_failover_ldap_connection_expired, connection);
    if (te == NULL) {
        DEBUG(SSSDBG_CRIT_FAILURE, "Out of memory!\n");
        return ENOMEM;
    }

    return EOK;
}

static errno_t
sss_failover_ldap_connection_setup_idle(
    struct tevent_context *ev,
    struct sss_failover_ldap_connection *connection,
    int idle_timeout);

static void
sss_failover_ldap_connection_idle(struct tevent_context *ev,
                                  struct tevent_timer *te,
                                  struct timeval current_time,
                                  void *pvt)
{
    struct sss_failover_ldap_connection *connection;
    errno_t ret;

    connection = talloc_get_type(pvt, struct sss_failover_ldap_connection);

    if (connection->idle_since != 0 && connection->idle_since + connection->idle_timeout <= time(NULL)) {
        DEBUG(SSSDBG_TRACE_ALL,
              "Connection %p has reached idle timeout, releasing it\n", connection);
        sss_failover_connection_remove(connection->fctx, connection);
        return;
    }

    /* Not idle enough. */
    ret = sss_failover_ldap_connection_setup_idle(ev, connection,
                                                  connection->idle_timeout);
    if (ret != EOK) {
        DEBUG(SSSDBG_CRIT_FAILURE, "Unable to setup connection idle handler, "
                                   "idle timeout will not work\n");
    }
}

static errno_t
sss_failover_ldap_connection_setup_idle(
    struct tevent_context *ev,
    struct sss_failover_ldap_connection *connection,
    int idle_timeout)
{
    struct tevent_timer *te;
    struct timeval tv = {0};

    if (idle_timeout <= 0) {
        DEBUG(SSSDBG_TRACE_FUNC, "Connection idle timeout is disabled\n");
        return EOK;
    }

    if (connection->fctx->vtable->conn_op_start.cb == NULL) {
        DEBUG(SSSDBG_CRIT_FAILURE, "Bug: conn_op_start callback is not set, "
                                   "but idle timer relies on it\n");
        return ENOTSUP;
    }

    if (connection->fctx->vtable->conn_op_done.cb == NULL) {
        DEBUG(SSSDBG_CRIT_FAILURE, "Bug: conn_op_done callback is not set, "
                                   "but idle timer relies on it\n");
        return ENOTSUP;
    }

    if (connection->idle_since == 0) {
        tv = tevent_timeval_current_ofs(idle_timeout, 0);
    } else {
        tv = tevent_timeval_set(connection->idle_since + idle_timeout, 0);
    }

    DEBUG(SSSDBG_TRACE_ALL,
          "Scheduling connection idle timer to run at %"SPRItime"\n", tv.tv_sec);

    te = tevent_add_timer(ev, connection, tv, sss_failover_ldap_connection_idle,
                          connection);
    if (te == NULL) {
        return ENOMEM;
    }

    return EOK;
}

static void sss_failover_ldap_connect_done(struct tevent_req *subreq);

struct tevent_req *
sss_failover_ldap_connect_send(TALLOC_CTX *mem_ctx,
                               struct tevent_context *ev,
                               struct sss_failover_ctx *fctx,
                               struct sss_failover_server *server,
                               bool authenticate_connection,
                               bool read_rootdse,
                               enum sss_failover_transaction_tls force_tls,
                               time_t kinit_expiration_time,
                               void *pvt)
{
    struct sss_failover_ldap_connect_state *state;
    struct sdap_options *opts;
    struct tevent_req *subreq;
    struct tevent_req *req;
    enum connect_tls tls;
    errno_t ret;

    opts = talloc_get_type_abort(pvt, struct sdap_options);

    req = tevent_req_create(mem_ctx, &state,
                            struct sss_failover_ldap_connect_state);
    if (req == NULL) {
        DEBUG(SSSDBG_CRIT_FAILURE, "tevent_req_create() failed\n");
        return NULL;
    }

    state->ev = ev;
    state->fctx = fctx;
    state->op_timeout = dp_opt_get_int(opts->basic, SDAP_OPT_TIMEOUT);
    state->idle_timeout = dp_opt_get_int(opts->basic, SDAP_IDLE_TIMEOUT);

    state->connection = talloc_zero(state, struct sss_failover_ldap_connection);
    if (state->connection == NULL) {
        DEBUG(SSSDBG_CRIT_FAILURE, "Out of memory\n");
        ret = ENOMEM;
        goto done;
    }

    state->connection->fctx = fctx;
    state->connection->op_count = 0;
    state->connection->idle_timeout = state->idle_timeout;
    state->connection->idle_since = time(NULL);

    state->connection->server = talloc_reference(state->connection, server);
    if (state->connection->server == NULL) {
        DEBUG(SSSDBG_CRIT_FAILURE, "Out of memory\n");
        ret = ENOMEM;
        goto done;
    }

    state->connection->uri = talloc_strdup(state->connection, server->uri);
    if (state->connection->uri == NULL) {
        DEBUG(SSSDBG_CRIT_FAILURE, "Out of memory\n");
        ret = ENOMEM;
        goto done;
    }

    talloc_set_destructor(state->connection,
                          sss_failover_ldap_connection_destructor);

    if (ldap_is_ldapi_url(server->uri)) {
        /* Don't force TLS on if we're a unix domain socket */
        force_tls = SSS_FAILOVER_TRANSACTION_TLS_OFF;
    }

    switch (force_tls) {
    case SSS_FAILOVER_TRANSACTION_TLS_DEFAULT:
        tls = CON_TLS_DFL;
        break;
    case SSS_FAILOVER_TRANSACTION_TLS_ON:
        tls = CON_TLS_ON;
        break;
    case SSS_FAILOVER_TRANSACTION_TLS_OFF:
        tls = CON_TLS_OFF;
        break;
    default:
        DEBUG(SSSDBG_CRIT_FAILURE, "Unknown TLS mode: %d\n", force_tls);
        ret = EINVAL;
        goto done;
    }

    subreq = sdap_cli_connect_send(state, ev, opts, server->uri,
                                   server->addr->sockaddr,
                                   server->addr->sockaddr_len, !read_rootdse,
                                   tls, !authenticate_connection,
                                   kinit_expiration_time);
    if (subreq == NULL) {
        ret = ENOMEM;
        goto done;
    }

    tevent_req_set_callback(subreq, sss_failover_ldap_connect_done, req);

    return req;

done:
    tevent_req_error(req, ret);
    tevent_req_post(req, ev);

    return req;
}

static void
sss_failover_ldap_connect_done(struct tevent_req *subreq)
{
    struct sss_failover_ldap_connect_state *state;
    struct tevent_req *req;
    errno_t ret;

    req = tevent_req_callback_data(subreq, struct tevent_req);
    state = tevent_req_data(req, struct sss_failover_ldap_connect_state);

    ret = sdap_cli_connect_recv(subreq, state, &state->connection->sh,
                                &state->connection->srv_opts);
    talloc_zfree(subreq);
    if (ret != EOK) {
        goto done;
    }

    talloc_steal(state->connection, state->connection->sh);
    talloc_steal(state->connection, state->connection->srv_opts);

    ret = sss_failover_ldap_connection_setup_expiration(state->ev,
                state->connection, state->connection->sh->expire_time,
                state->op_timeout);
    if (ret != EOK) {
        DEBUG(SSSDBG_CRIT_FAILURE,
              "Unable to setup connection expiration handler [%d]: %s\n",
              ret, sss_strerror(ret));
        goto done;
    }

    ret = sss_failover_ldap_connection_setup_idle(state->ev, state->connection,
                                                  state->idle_timeout);
    if (ret != EOK) {
        DEBUG(SSSDBG_CRIT_FAILURE,
              "Unable to setup connection idle handler [%d]: %s\n",
              ret, sss_strerror(ret));
        goto done;
    }

done:
    if (ret != EOK) {
        tevent_req_error(req, ret);
        return;
    }

    tevent_req_done(req);
}

errno_t
sss_failover_ldap_connect_recv(TALLOC_CTX *mem_ctx,
                               struct tevent_req *req,
                               void **_connection)
{
    struct sss_failover_ldap_connect_state *state;
    state = tevent_req_data(req, struct sss_failover_ldap_connect_state);

    TEVENT_REQ_RETURN_ON_ERROR(req);

    if (_connection != NULL) {
        *_connection = (void*)talloc_steal(mem_ctx, state->connection);
    }

    return EOK;
}

bool
sss_failover_ldap_conn_reusable(struct sss_failover_ctx *fctx,
                                void *connection,
                                void *pvt)
{
    struct sss_failover_ldap_connection *conn;

    if (connection == NULL) {
        return false;
    }

    conn = talloc_get_type_abort(connection,
                                 struct sss_failover_ldap_connection);

    /* sh->connected is false already when being disconnected */
    if (conn->sh == NULL || !conn->sh->connected) {
        return false;
    }

    /* do not reuse the connection if it is expired */
    return conn->expire_time == 0 || time(NULL) < conn->expire_time;
}

void
sss_failover_ldap_connect_op_start(struct sss_failover_ctx *fctx,
                                   void *connection,
                                   void *pvt)
{
    struct sss_failover_ldap_connection *conn;

    conn = talloc_get_type_abort(connection,
                                 struct sss_failover_ldap_connection);

    conn->op_count++;
    conn->idle_since = 0;
}

void
sss_failover_ldap_connect_op_done(struct sss_failover_ctx *fctx,
                                  void *connection,
                                  void *pvt)
{
    struct sss_failover_ldap_connection *conn;

    conn = talloc_get_type_abort(connection,
                                 struct sss_failover_ldap_connection);

    conn->op_count--;
    if (conn->op_count == 0) {
        conn->idle_since = time(NULL);
        return;
    }

    if (conn->op_count < 0) {
        DEBUG(SSSDBG_CRIT_FAILURE,
              "Bug: op_count < 0, idle timeout will not work correctly\n");
    }
}
