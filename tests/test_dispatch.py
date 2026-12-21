from pathlib import Path
import runpy, unittest, copy
resolve=runpy.run_path(str(Path(__file__).resolve().parent.parent/'bin'/'dispatch.py'))['resolve']
s='12345678-1234-4321-8765-123456789012'
ctx='ctx_abc'
class Identity(unittest.TestCase):
    def setUp(self):
        self.resource={'ownerDispatchId':ctx,'endpointIncarnation':'structured:'+s}
        self.entry={'dispatchId':ctx,'resource':self.resource,'dispatchStatus':'dispatched'}
        self.rows=[self.entry]
        self.details={'worker':{'state':'ready','dispatchId':ctx},'dispatch':{'status':'dispatched','processIncarnation':'structured:'+s,'hostScope':{'kind':'local','hostId':'local'},'id':ctx},'terminalResource':self.resource}
        self.work={'botName':'DemoBot','items':[{'dispatchId':ctx,'state':'working'}]}
    def read(self,*args,session=None):
        if args[0]=='bot':return self.work
        if args[1]=='worker-show':return self.details
        return {'workers':self.rows,'scope':{'source':'bound','run':'run_1'},'page':{'hasMore':False}}
    def test_worker(self):self.assertEqual(resolve(s,'DemoBot',self.read),ctx)
    def test_home(self):
        self.rows=[]
        self.assertEqual(resolve(s,'DemoBot',self.read),'coordinator')
    def test_stale(self):
        self.entry['dispatchStatus']='failed'
        self.assertRaises(ValueError,resolve,s,'DemoBot',self.read)
    def test_revoked(self):
        self.details['dispatch']['capabilityRevokedAt']='now'
        self.assertRaises(ValueError,resolve,s,'DemoBot',self.read)
    def test_followup(self):
        old=copy.deepcopy(self.entry)
        old.update(dispatchId='ctx_old',dispatchStatus='failed')
        self.rows.insert(0,old)
        self.assertEqual(resolve(s,'DemoBot',self.read),ctx)
    def test_wrong_bot(self):
        self.work['botName']='OtherBot'
        self.assertRaises(ValueError,resolve,s,'DemoBot',self.read)
    def test_different_session(self):
        self.details['dispatch']['processIncarnation']='structured:other'
        self.assertRaises(ValueError,resolve,s,'DemoBot',self.read)
    def test_remote(self):
        self.work['items'][0]['server']='elsewhere'
        self.assertRaises(ValueError,resolve,s,'DemoBot',self.read)
if __name__=='__main__': unittest.main()
