from types import SimpleNamespace

from vigil.engine.supervisor import CameraSupervisor


class FakeProcess:
    def __init__(self, **kwargs):
        self.kwargs = kwargs
        self.started = False
        self.alive = False
        self.terminated = False

    def start(self):
        self.started = True
        self.alive = True

    def is_alive(self):
        return self.alive

    def terminate(self):
        self.terminated = True
        self.alive = False

    def join(self, timeout=None):
        return None

    def kill(self):
        self.alive = False


class FakeContext:
    def __init__(self):
        self.processes = []

    def Process(self, **kwargs):
        process = FakeProcess(**kwargs)
        self.processes.append(process)
        return process


def loaded(camera_id, fingerprint):
    return SimpleNamespace(runtime=SimpleNamespace(camera_id=camera_id), fingerprint=fingerprint)


def test_supervisor_starts_camera_by_id_and_replaces_changed_config():
    context = FakeContext()
    supervisor = CameraSupervisor(lambda: None, context=context, max_workers=2)
    desired = {"camera-1": loaded("camera-1", "v1")}
    supervisor._configs = lambda: desired

    supervisor.reconcile()
    first = context.processes[0]
    assert first.started
    assert first.kwargs["args"] == ("camera-1",), "camera URL must not be passed through the process args"
    assert "private" not in first.kwargs["name"]

    desired["camera-1"] = loaded("camera-1", "v2")
    supervisor.reconcile()
    assert first.terminated
    assert len(context.processes) == 2
    assert context.processes[1].started
    assert supervisor.slots["camera-1"].fingerprint == "v2"

    supervisor.stop()
    supervisor.run_forever()
