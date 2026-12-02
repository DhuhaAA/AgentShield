"""Fixed trusted native analysis child. Guards are not an OS-enforced sandbox."""
import json,os,resource,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from agent_public.analyze import analyze
from agent_public.isolation import restrict_linux

def restrict():
    resource.setrlimit(resource.RLIMIT_CORE,(0,0))
    resource.setrlimit(resource.RLIMIT_CPU,(2,2))
    resource.setrlimit(resource.RLIMIT_NOFILE,(32,32))
    resource.setrlimit(resource.RLIMIT_FSIZE,(0,0))
    if sys.platform=='linux':
        resource.setrlimit(resource.RLIMIT_AS,(256*1024*1024,256*1024*1024))
        restrict_linux()
    def guard(event,args):
        if event=='open' or event.startswith(('socket.','subprocess.','os.exec','os.spawn')) or event in ('os.listdir','os.scandir','os.remove','os.rename','os.mkdir','os.rmdir','os.system','ctypes.dlopen'):
            raise PermissionError('Worker operation disabled')
    sys.addaudithook(guard)

def main():
    restrict()
    try:
        raw=sys.stdin.buffer.read(131073)
        if len(raw)>131072:raise ValueError('budget')
        result=analyze(json.loads(raw))
        sys.stdout.write(json.dumps(result,ensure_ascii=False,allow_nan=False))
    except Exception:
        sys.stdout.write('{"error":"Analysis unavailable"}');return 1
    return 0
if __name__=='__main__':raise SystemExit(main())
