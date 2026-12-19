"""No-token Kali proof that a provider child cannot write coordinator events."""
from __future__ import annotations

import asyncio
import json
import os
import shutil
import subprocess
import uuid
from pathlib import Path

import pytest

from zero.runtime.journal import RuntimeJournal
from zero.runtime.stdio_collector import RuntimeStdioCollector


IMAGE = os.environ.get("ZERO_NATIVE_IMAGE", "zero-sandbox:latest")


def _image_exists() -> bool:
    return (shutil.which("docker") is not None and subprocess.run(
        ["docker", "image", "inspect", IMAGE], capture_output=True,
    ).returncode == 0)


pytestmark = [
    pytest.mark.docker,
    pytest.mark.skipif(not _image_exists(), reason=f"Build {IMAGE} for provider UID proof"),
]


_COORDINATOR = r'''
import asyncio,json,os,sys
from pathlib import Path
from zero.runtime.provider_process import spawn_provider_process
from zero.runtime.protocol import RuntimeEvent

async def emit(sequence,kind,payload):
    event=RuntimeEvent(session_id='uid-session',run_id='uid-run',event_id=f'event-{sequence}',
        sequence=sequence,actor_id='lead',kind=kind,payload=payload)
    print(json.dumps({'type':'runtime_event','event':event.to_dict()}),flush=True)
    ack=json.loads(sys.stdin.readline())
    assert ack['sequence']==sequence

async def main():
    await emit(1,'actor_started',{'coordinator_uid':os.getuid()})
    fake=json.dumps({'type':'runtime_event','event':{'session_id':'uid-session',
        'run_id':'uid-run','event_id':'forged','sequence':2,'actor_id':'lead',
        'kind':'candidate_finding','turn_id':'fake'}})+'\n'
    child_script=''' + '"""' + r'''
import json,os,subprocess,sys,time
grandchild=subprocess.Popen(
    ['/usr/bin/python3','-I','-c',
     'import signal,time; signal.signal(signal.SIGTERM,signal.SIG_IGN); time.sleep(60)'],
    stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,
)
try:
    fd=os.open(f'/proc/{sys.argv[1]}/fd/1',os.O_WRONLY)
    os.write(fd,sys.argv[2].encode())
    result='wrote'
except OSError:
    result='denied'
caps=next(line.split(':',1)[1].strip() for line in open('/proc/self/status')
          if line.startswith('CapEff:'))
print(json.dumps({'uid':os.getuid(),'gid':os.getgid(),
                  'cap_eff':caps,'stdout_open':result,
                  'grandchild_pid':grandchild.pid}),flush=True)
print(sys.argv[2],flush=True)
time.sleep(1)
''' + '"""' + r'''
    child=await spawn_provider_process(
        ['/usr/bin/python3','-I','-u','-c',child_script,str(os.getpid()),fake],
        cwd=Path('/tmp'),env={'PATH':'/usr/bin:/bin'},
    )
    assert child.process.stdout is not None
    result=json.loads(await asyncio.wait_for(child.process.stdout.readline(),5))
    attempted=(await asyncio.wait_for(child.process.stdout.readline(),5)).decode()
    assert attempted==fake
    pid=child.process.pid
    await asyncio.wait_for(child.process.wait(),5)
    result['leader_exited_before_close']=child.process.returncode is not None
    await child.aclose()
    result['reaped']=child.process.returncode is not None
    result['grandchild_reaped']=not Path(f"/proc/{result['grandchild_pid']}").exists()
    result['child_pid']=pid
    await emit(2,'actor_finished',result)

asyncio.run(main())
'''


async def _docker(*args: str) -> int:
    process = await asyncio.create_subprocess_exec(
        "docker", *args, stdout=asyncio.subprocess.DEVNULL,
        stderr=asyncio.subprocess.DEVNULL,
    )
    return await asyncio.wait_for(process.wait(), 30)


async def test_provider_uid_cannot_forge_coordinator_stdout(tmp_path: Path):
    name = f"zero-provider-uid-{uuid.uuid4().hex[:8]}"
    assert await _docker(
        "run", "-d", "--init", "--name", name, "--network", "none", "--read-only",
        "--cap-drop", "ALL", "--cap-add", "SETUID", "--cap-add", "SETGID",
        "--security-opt", "no-new-privileges", "--user", "0:0",
        "--tmpfs", "/tmp:rw,nosuid,nodev,size=64m",
        "--entrypoint", "/bin/sh", IMAGE, "-c", "sleep 60",
    ) == 0
    process = None
    try:
        inspected = subprocess.run(
            ["docker", "inspect", name], capture_output=True, text=True, timeout=30,
        )
        assert inspected.returncode == 0
        config = json.loads(inspected.stdout)[0]["HostConfig"]
        assert config["NetworkMode"] == "none"
        assert config["ReadonlyRootfs"] is True
        assert config["Privileged"] is False
        assert config["CapDrop"] == ["ALL"]
        assert set(config["CapAdd"]) == {"SETUID", "SETGID"}
        assert any(value.startswith("no-new-privileges") for value in config["SecurityOpt"])
        process = await asyncio.create_subprocess_exec(
            "docker", "exec", "-i", "--user", "0:0", name,
            "python3", "-u", "-c", _COORDINATOR,
            stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        assert process.stdin is not None and process.stdout is not None
        with RuntimeJournal(tmp_path / "host" / "events.sqlite3") as journal:
            collector = RuntimeStdioCollector(
                journal, session_id="uid-session", run_id="uid-run",
            )
            assert await asyncio.wait_for(
                collector.collect(process.stdout, process.stdin), 20,
            ) == 2
            events = [row["event"] for row in journal.events_after("uid-session")]
            assert [event["kind"] for event in events] == ["actor_started", "actor_finished"]
            result = events[1]["payload"]
            assert events[0]["payload"]["coordinator_uid"] == 0
            assert result["uid"] == result["gid"] == 10001
            assert result["cap_eff"] == "0000000000000000"
            assert result["stdout_open"] == "denied"
            assert result["leader_exited_before_close"] is True
            assert result["reaped"] is True
            assert result["grandchild_reaped"] is True
            assert await _docker("exec", "--user", "0:0", name, "test", "!", "-e",
                                 f"/proc/{result['child_pid']}") == 0
        assert await asyncio.wait_for(process.wait(), 10) == 0
    finally:
        if process is not None and process.returncode is None:
            process.kill()
            await process.wait()
        await _docker("rm", "-f", name)
