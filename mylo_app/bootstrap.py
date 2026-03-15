import atexit
import threading


def start_runtime(
    *,
    storage,
    trace_path_engine,
    webhook_engine,
    logger,
    web_host,
    web_port,
    netflow_port,
    calculate_pps,
    collect_netflow,
):
    storage.init_db()
    storage.start_writer()
    atexit.register(storage.stop_writer)

    trace_path_engine.start()
    atexit.register(trace_path_engine.stop)

    webhook_engine.start()
    atexit.register(webhook_engine.stop)

    logger.info(
        "app_start web_host=%s web_port=%s netflow_port=%s db=%s",
        web_host,
        web_port,
        netflow_port,
        storage.DB_NAME,
    )

    threading.Thread(target=calculate_pps, daemon=True, name="pps-loop").start()
    threading.Thread(target=collect_netflow, daemon=True, name="netflow-collector").start()


def run_web(socketio, app, host, port):
    socketio.run(app, host=host, port=port, debug=False, allow_unsafe_werkzeug=True)
