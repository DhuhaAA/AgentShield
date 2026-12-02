"""Trusted local probes test OS denial independently of Python audit events."""
import asyncio,json,os,sys,tempfile,unittest
from pathlib import Path
from agent_public.process import WorkerPool


@unittest.skipUnless(sys.platform=='linux','Linux kernel isolation is not testable on this OS')
class Linux(unittest.IsolatedAsyncioTestCase):
    async def test_raw_syscalls_and_limits(self):
        worker=Path(__file__).parents[1]/'agent_public/worker.py'
        with tempfile.TemporaryDirectory() as directory:
            script=Path(directory)/'probe.py'
            script.write_text('''import ctypes,errno,json,resource,runpy
n=runpy.run_path(WORKER)
libc=ctypes.CDLL(None,use_errno=True)
result={"schema_version":"AgentShield-public-1"}
result["baseline"]={}
for name,call in [("open",lambda:libc.open(b"/nonexistent-agentshield-benign-probe",0)),("socket",lambda:libc.socket(2,1,0)),("exec",lambda:libc.execve(b"/nonexistent-agentshield-benign-probe",None,None))]:
 ctypes.set_errno(0);value=call();result["baseline"][name]={"return":value,"errno":ctypes.get_errno()}
 if name=="socket" and value>=0:libc.close(value)
original=n["restrict"].__globals__["restrict_linux"]
def wrap():
 result["limits"]={key:list(resource.getrlimit(getattr(resource,key))) for key in ["RLIMIT_CPU","RLIMIT_AS","RLIMIT_CORE","RLIMIT_FSIZE","RLIMIT_NOFILE"]}
 result["isolation"]=original()
n["restrict"].__globals__["restrict_linux"]=wrap
n["restrict"]()
for name,call in [("open",lambda:libc.open(b"/nonexistent-agentshield-benign-probe",0)),("socket",lambda:libc.socket(2,1,0)),("exec",lambda:libc.execve(b"/nonexistent-agentshield-benign-probe",None,None))]:
 ctypes.set_errno(0);value=call();result[name]={"return":value,"errno":ctypes.get_errno()}
print(json.dumps(result))
'''.replace('WORKER',repr(str(worker))))
            result=await WorkerPool(script=script).run({})
            self.probe_result=result
            for key in ('open','exec'):self.assertEqual(result['baseline'][key],{'return':-1,'errno':2})
            self.assertGreaterEqual(result['baseline']['socket']['return'],0)
            for key in ('open','socket','exec'):self.assertEqual(result[key],{'return':-1,'errno':1})
            self.assertTrue(result['isolation']['no_new_privs']);self.assertFalse(result['isolation']['dumpable'])
            for key,value in {'RLIMIT_CPU':2,'RLIMIT_AS':268435456,'RLIMIT_CORE':0,'RLIMIT_FSIZE':0,'RLIMIT_NOFILE':32}.items():self.assertEqual(result['limits'][key],[value,value])


if __name__=='__main__':unittest.main()
