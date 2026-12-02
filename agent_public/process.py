"""One admitted child, no analysis queue; hard deadline with kill and reap."""
import asyncio,json,os,signal,sys
from pathlib import Path

class Busy(Exception):pass
class Deadline(Exception):pass
class WorkerFailure(Exception):pass

class WorkerPool:
    def __init__(self,*,deadline=15.0,grace=0.5,script=None):
        self.deadline=deadline;self.grace=grace
        self.script=script or Path(__file__).with_name('worker.py')
        self.busy=False;self.last_cleanup=None
    async def cleanup(self,proc):
        if proc.returncode is None:
            try:os.killpg(proc.pid,signal.SIGTERM)
            except ProcessLookupError:pass
            try:await asyncio.wait_for(proc.wait(),self.grace)
            except asyncio.TimeoutError:
                try:os.killpg(proc.pid,signal.SIGKILL)
                except ProcessLookupError:pass
                await asyncio.wait_for(proc.wait(),self.grace)
        self.last_cleanup={'pid':proc.pid,'returncode':proc.returncode,'reaped':proc.returncode is not None}
    async def run(self,data):
        if self.busy:raise Busy()
        self.busy=True;proc=None;reaped=True
        try:
            proc=await asyncio.create_subprocess_exec(sys.executable,'-I','-B',str(self.script),stdin=asyncio.subprocess.PIPE,stdout=asyncio.subprocess.PIPE,stderr=asyncio.subprocess.DEVNULL,env={'PATH':'/usr/bin:/bin','PYTHONHASHSEED':'0','PYTHONDONTWRITEBYTECODE':'1','LANG':'C.UTF-8'},cwd=str(Path(self.script).parent),start_new_session=True,limit=2*1024*1024)
            async def exchange():
                proc.stdin.write(json.dumps(data,ensure_ascii=False).encode());await proc.stdin.drain();proc.stdin.close()
                parts=[];size=0
                while True:
                    chunk=await proc.stdout.read(65536)
                    if not chunk:break
                    size+=len(chunk)
                    if size>2*1024*1024:raise WorkerFailure()
                    parts.append(chunk)
                result=b''.join(parts)
                await proc.wait()
                if proc.returncode!=0:raise WorkerFailure()
                payload=json.loads(result)
                if not isinstance(payload,dict) or payload.get('schema_version')!='AgentShield-public-1':raise WorkerFailure()
                return payload
            try:return await asyncio.wait_for(exchange(),self.deadline)
            except asyncio.TimeoutError:raise Deadline() from None
            except (ValueError,BrokenPipeError,ConnectionResetError):raise WorkerFailure() from None
        finally:
            if proc is not None:
                try:await asyncio.shield(self.cleanup(proc))
                except (asyncio.TimeoutError,asyncio.CancelledError):
                    reaped=False
                    # Fail closed: capacity is not released while cleanup is unknown.
            if reaped:self.busy=False
