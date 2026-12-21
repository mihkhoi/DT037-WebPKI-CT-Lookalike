"""Small monitoring API adapter; HTTP/security stays in review_server."""


def get_monitor_response(service, path, query):
    if service is None:
        raise ValueError("Monitoring is unavailable in this server instance.")
    mode = query.get("mode", ["replay"])[0]
    if path == "/api/monitor/status":
        return service.status(mode)
    store = service.store(mode)
    if path == "/api/monitor/alerts":
        return store.list_alerts(query.get("state", ["all"])[0], int(query.get("offset", ["0"])[0]))
    if path == "/api/monitor/alert":
        return store.detail(query.get("id", [""])[0])
    if path == "/api/monitor/export":
        return store.export_public()
    raise ValueError("Unknown monitoring endpoint.")


def post_monitor_response(service, path, body):
    if service is None:
        raise ValueError("Monitoring is unavailable in this server instance.")
    mode = body.get("mode", "replay")
    if path == "/api/monitor/start":
        return service.start(mode, body.get("once", False))
    if path == "/api/monitor/stop":
        return service.stop()
    if path == "/api/monitor/state":
        return service.store(mode).set_state(
            body.get("id", ""), body.get("state", ""), body.get("notes", ""), body.get("revision")
        )
    raise ValueError("Unknown monitoring endpoint.")
