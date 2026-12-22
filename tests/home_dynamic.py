import asyncio
from pathlib import Path
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools/home'))
import gateway as g


class Directory(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.r = g.Registry(Path(tmp.name)/'config', {('taken.router.vps', 80): None}, {'owner', 'guest'})
        self.e = dict(ip='192.168.11.10', port=5678, user='owner', machine='mini', expires=int(time.time())+30)

    def test_aliases(self):
        self.r.update('ping', self.e)
        for key in [('ping.router.vps',80), ('mini.machine.vps',5678)]:
            self.assertEqual(self.r.lookup(key,'owner'), ('ping',self.e))
            self.assertIsNone(self.r.lookup(key,'guest'))
        self.assertIsNone(self.r.lookup(('mini.machine.vps',22),'owner'))
        with patch.object(time,'time',return_value=self.e['expires']):
            self.assertEqual(self.r.read(),{})
            # An expired lease belonging to a removed user must not wedge read() or update().
            r_pruned = g.Registry(self.r.path.with_name('config'), {('ping.router.vps', 80): None}, {'guest'})
            self.assertEqual(r_pruned.read(), {})
            r_pruned.update('ping', None)

    def test_conflict(self):
        for name, opts in [('taken',{}),('bad',{'port':0}),('bad',{'ip':'127.0.0.1'}),
                           ('bad',{'ip':'8.8.8.8'}),('bad',{'user':'missing'}),('*.test',{})]:
            with self.assertRaises(ValueError): self.r.update(name,dict(self.e,**opts))
        self.r.update('ping',self.e)
        with self.assertRaises(ValueError): self.r.update('new', self.e)
        with self.assertRaises(ValueError): self.r.update('new',dict(self.e,port=55,ip='192.168.11.11'))

    async def test_revoke(self):
        self.r.update('ping',self.e)
        session=asyncio.create_task(asyncio.sleep(10))
        watcher=asyncio.create_task(self.r.watch('ping',self.e,session))
        await asyncio.sleep(0)
        self.r.update('ping',None)
        await asyncio.wait_for(watcher,2)
        self.assertTrue(session.cancelled())

    def test_discover(self):
        with patch.object(g.subprocess,'run') as run:
            run.return_value.stdout=b'=;eth1;IPv4;x;x;local;Mini.local;192.168.11.10;3;\n=;eth2;IPv4;x;x;local;bad.local;192.168.11.5;3;\n'
            self.assertEqual(g.discover('eth1'),[('mini.local','192.168.11.10')])

    def test_catalog(self):
        item = dict(machine='nas', port=4533, user='owner', local=True)
        obj = dict(machines={'nas':'nas.local'}, services={'music':item})
        self.r.catalog.touch(mode=0o600)
        self.r.catalog.write_text(g.json.dumps(obj))
        key = ('music.router.vps',80)
        self.assertEqual(self.r.lookup(key,'owner')[1]['ip'],'127.0.0.1')
        self.assertIsNone(self.r.lookup(key,'guest'))
        self.assertIsNone(self.r.lookup(('nas.machine.vps',4533),'owner'))
        with self.assertRaises(ValueError): self.r.update('music',self.e)
        self.r.listen_port = 4533
        with self.assertRaises(ValueError): self.r.configured()
        item['user'] = None
        self.r.catalog.write_text(g.json.dumps(obj))
        self.assertIsNone(self.r.lookup(key,'owner'))

    def test_resolve(self):
        devices = {'workstation':'workstation.local'}
        with patch.object(g, 'discover', return_value=[('workstation.local','192.168.1.47')]) as discovery:
            self.assertEqual(g.resolve_device(devices,'workstation','eth1'),'192.168.1.47')
            with self.assertRaises(ValueError): g.resolve_device(devices,'other','eth1')
            with self.assertRaises(ValueError): g.resolve_device(devices,'workstation','eth1','workstation.local','192.168.1.42')
            discovery.return_value.append(('workstation.local','192.168.1.42'))
            with self.assertRaises(ValueError): g.resolve_device(devices,'workstation','eth1')
            discovery.return_value=[]
            with self.assertRaises(ValueError): g.resolve_device(devices,'workstation','eth1')


if __name__=='__main__': unittest.main()
