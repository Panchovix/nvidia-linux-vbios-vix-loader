"""Native package callbacks defer, then select the kernel after transaction completion."""
import contextlib
import io
import json
from pathlib import Path
import sys
from types import SimpleNamespace
import tempfile
import unittest
from unittest.mock import Mock,patch
from nvidia_vbios.lifecycle import __main__ as cli
from nvidia_vbios.lifecycle.security import LifecycleError, locked
sys.path.insert(0,str(Path(__file__).resolve().parent))
import test_lifecycle as fixtures

class CallbackTests(unittest.TestCase):
 def test_deferred_callback_never_waits_for_own_parent_package_lock(self):
  ops=Mock();worker=Mock(ops=ops)
  with patch.object(cli,'Path') as paths, patch.object(cli,'load_config',return_value=SimpleNamespace(raw={'enabled':True})), patch.object(cli,'Reconciler',return_value=worker),patch.object(cli,'queue_event') as queue:
   paths.return_value.exists.return_value=True
   self.assertEqual(cli.main(['post-transaction','--defer']),0)
  queue.assert_called_once_with('changed','userspace',operations=ops)
  ops._run.assert_called_once_with(['systemctl','start','--no-block','nvidia-vbios-reconcile.service'])
  ops.start_reconcile.assert_not_called()

 def test_deferred_callback_skips_systemctl_without_systemd(self):
  ops=Mock();worker=Mock(ops=ops)
  def fake_path(value):
   p=Mock()
   p.exists.return_value=(value != '/run/systemd/system')
   return p
  with patch.object(cli,'Path',side_effect=fake_path), patch.object(cli,'load_config',return_value=SimpleNamespace(raw={'enabled':True})), patch.object(cli,'Reconciler',return_value=worker), patch.object(cli,'queue_event') as queue:
   self.assertEqual(cli.main(['post-transaction','--defer']),0)
  queue.assert_called_once_with('changed','userspace',operations=ops)
  ops._run.assert_not_called()
  ops.start_reconcile.assert_not_called()

 def test_kernel_discovery_waits_for_parent_and_refreshes_on_lock_race(self):
  for provider in ('pacman','rpm','deb'):
   with self.subTest(provider=provider):
    ops=Mock(assert_transaction_idle=Mock(),platform=SimpleNamespace(package_provider=provider))
    ops.assert_transaction_idle.side_effect=[LifecycleError('update/build lock busy'),None,None]
    worker=Mock(ops=ops)
    worker.reconcile.side_effect=[LifecycleError('update/build lock busy'),{'state':'ready'}]
    with tempfile.TemporaryDirectory() as temp,patch.object(cli,'STATE',temp),patch.object(cli,'Reconciler',return_value=worker),patch.object(cli,'installed_kernels',side_effect=[['6.10'],['6.11']]) as kernels,patch.object(cli.time,'sleep') as sleep,contextlib.redirect_stdout(io.StringIO()):
     self.assertEqual(cli.main(['reconcile']),0)
    self.assertEqual(kernels.call_count,2)
    self.assertEqual([call.args[0] for call in worker.reconcile.call_args_list],['6.10','6.11'])
    self.assertEqual([call.args[0] for call in sleep.call_args_list],[0.5,1.0])

 def test_dry_run_does_not_take_native_callback_lock(self):
  for provider in ('deb','rpm','pacman'):
   with self.subTest(provider=provider):
    ops=Mock(assert_transaction_idle=Mock(),platform=SimpleNamespace(package_provider=provider));worker=Mock(ops=ops);worker.reconcile.return_value={'state':'ready'}
    with tempfile.TemporaryDirectory() as temp,patch.object(cli,'STATE',temp),patch.object(cli,'Reconciler',return_value=worker),patch.object(cli,'installed_kernels',return_value=['6.10']),contextlib.redirect_stdout(io.StringIO()):
     self.assertEqual(cli.main(['reconcile','--dry-run']),0)
    ops.assert_transaction_idle.assert_not_called()

 def test_only_the_service_skips_a_build_that_failed_with_the_same_inputs(self):
  for explicit,automatic in ((False,True),(True,False)):
   with self.subTest(explicit=explicit):
    ops=Mock(assert_transaction_idle=Mock(),platform=SimpleNamespace(package_provider='rpm'));worker=Mock(ops=ops);worker.reconcile.return_value={'state':'ready'}
    with tempfile.TemporaryDirectory() as temp,patch.object(cli,'STATE',temp),patch.object(cli,'Reconciler',return_value=worker),patch.object(cli,'installed_kernels',return_value=['6.10']),contextlib.redirect_stdout(io.StringIO()):
     self.assertEqual(cli.main(['reconcile'],explicit=explicit),0)
    worker.reconcile.assert_called_once_with('6.10',dry_run=False,select_default=False,automatic=automatic)
  # `nvbios system reconcile` (also run by setup) is explicit.
  from nvidia_vbios import cli as nvbios
  with patch.object(cli,'main',return_value=0) as lifecycle:
   self.assertEqual(nvbios.main(['system','reconcile','--kernel','6.10']),0)
  lifecycle.assert_called_once_with(['reconcile','--kernel','6.10'],explicit=True)

 def test_queue_with_busy_reconcile_lock_is_deferred_and_still_queued(self):
  case=fixtures.LifecycleTests(methodName='runTest');case.setUp();self.addCleanup(case.doCleanups)
  ready=case.worker.reconcile(fixtures.NEW);case.add_kernel(fixtures.NEXT)
  case.ops.environment['saved_entry']='normal-'+fixtures.NEXT
  state=case.root/fixtures.STATE.lstrip('/')
  with locked(state/'reconcile.lock',case.root):
   event=cli.queue_event('add',fixtures.NEXT,case.root,case.ops)
  self.assertTrue(event['deferred']);self.assertNotIn('retained_default',event)
  self.assertEqual(json.loads((state/'pending'/(fixtures.NEXT+'.json')).read_text())['action'],'add')
  # The running owner decides; the hook itself changes nothing else.
  self.assertEqual(case.ops.environment['saved_entry'],'normal-'+fixtures.NEXT)
  self.assertEqual(case.ops.builds,1);self.assertNotEqual(ready['entry'],'normal-'+fixtures.NEXT)

 def test_deferred_post_transaction_and_queue_exit_zero_without_systemctl(self):
  for args in (['post-transaction'],['post-transaction','--defer'],['queue','add','6.11']):
   with self.subTest(args=args):
    ops=Mock();worker=Mock(ops=ops);stderr=io.StringIO()
    deferred={'action':'changed','kernel':'userspace','queued':1.0,'deferred':True}
    with patch.object(cli,'Path') as paths,patch.object(cli,'load_config',return_value=SimpleNamespace(raw={'enabled':True})),patch.object(cli,'Reconciler',return_value=worker),patch.object(cli,'queue_event',return_value=deferred) as queue,contextlib.redirect_stderr(stderr),contextlib.redirect_stdout(io.StringIO()):
     paths.return_value.exists.return_value=True
     self.assertEqual(cli.main(args),0)
    queue.assert_called_once()
    self.assertIn('VBIOS_DEFERRED: reconcile running; queued',stderr.getvalue())
    ops._run.assert_not_called();ops.start_reconcile.assert_not_called()

 def test_driver_drift_result_exits_zero_and_clears_pending(self):
  ops=Mock(assert_transaction_idle=Mock(),platform=SimpleNamespace(package_provider='rpm'));worker=Mock(ops=ops)
  drift={'state':'driver-drift','marker':'VBIOS_DRIFT','installed_driver':'615.78.08'}
  worker.reconcile.return_value=drift
  for fetched in ({'state':'failed'},{'state':'registered'}):
   with self.subTest(fetched=fetched['state']):
    final=dict(drift,source_fetch=fetched) if fetched['state']=='failed' else {'state':'ready','source_fetch':fetched}
    out=io.StringIO()
    with tempfile.TemporaryDirectory() as temp,patch.object(cli,'STATE',temp),patch.object(cli,'checked_path'),patch.object(cli,'Reconciler',return_value=worker),patch.object(cli,'installed_kernels',return_value=['6.10']),patch.object(cli,'after_drift',return_value=final) as after,contextlib.redirect_stdout(out):
     pending=Path(temp)/'pending';pending.mkdir();(pending/'6.10.json').write_text('{}')
     self.assertEqual(cli.main(['reconcile']),0)
     self.assertFalse(list(pending.glob('*.json')))
    after.assert_called_once_with(worker,'6.10',drift)
    self.assertEqual(json.loads(out.getvalue()),final)

 def test_empty_queue_lock_lives_outside_watched_directory(self):
  with tempfile.TemporaryDirectory() as temp, patch.object(cli, 'checked_path'):
   state = Path(temp)
   pending = state / "pending"
   pending.mkdir()
   seen = cli._snapshot_pending(pending)
   self.assertEqual(seen, {})
   self.assertFalse(cli._consume_pending(pending, seen))
   self.assertTrue((state / "pending.lock").is_file())
   self.assertEqual(list(pending.iterdir()), [])

 def test_pending_event_arriving_during_reconcile_triggers_bounded_inprocess_pass(self):
  ops=Mock(assert_transaction_idle=Mock(),platform=SimpleNamespace(package_provider='rpm'))
  worker=Mock(ops=ops)
  with tempfile.TemporaryDirectory() as temp:
   pending=Path(temp)/'pending';pending.mkdir()
   (pending/'6.10.json').write_text('{"action":"add","queued":1.0}')
   (pending/'userspace.json').write_text('{"action":"changed","queued":1.0}')
   calls=[]
   def during_reconcile(kernel,**kwargs):
    calls.append(kernel)
    if len(calls)==1:
     # A new kernel event arrives and userspace.json is replaced (new inode + bytes) during pass 1.
     (pending/'6.11.json').write_text('{"action":"add","queued":2.0}')
     tmp=pending/'userspace.json.tmp'
     tmp.write_text('{"action":"changed","queued":2.0}')
     tmp.replace(pending/'userspace.json')
    return {'state':'ready','kernel':kernel}
   worker.reconcile.side_effect=during_reconcile
   out=io.StringIO()
   with patch.object(cli,'STATE',temp),patch.object(cli,'checked_path'),patch.object(cli,'Reconciler',return_value=worker),patch.object(cli,'installed_kernels',side_effect=[['6.10'],['6.10','6.11']]),contextlib.redirect_stdout(out):
    self.assertEqual(cli.main(['reconcile']),0)
   self.assertEqual(calls,['6.10','6.11'])
   self.assertFalse(list(pending.glob('*.json')))
   self.assertEqual(json.loads(out.getvalue())['kernel'],'6.11')
   # Never self-invoke systemctl start on our own active Type=oneshot unit.
   ops._run.assert_not_called()

 def test_bounded_reconcile_passes_leave_overflow_events_for_timer(self):
  ops=Mock(assert_transaction_idle=Mock(),platform=SimpleNamespace(package_provider='rpm'))
  worker=Mock(ops=ops)
  with tempfile.TemporaryDirectory() as temp:
   pending=Path(temp)/'pending';pending.mkdir()
   (pending/'0.json').write_text('{"queued":0}')
   count=0
   def always_newer(kernel,**kwargs):
    nonlocal count
    count+=1
    (pending/f'{count}.json').write_text(f'{{"queued":{count}}}')
    return {'state':'ready','pass':count}
   worker.reconcile.side_effect=always_newer
   with patch.object(cli,'STATE',temp),patch.object(cli,'checked_path'),patch.object(cli,'Reconciler',return_value=worker),patch.object(cli,'installed_kernels',return_value=['6.10']),contextlib.redirect_stdout(io.StringIO()):
    self.assertEqual(cli.main(['reconcile']),0)
   self.assertEqual(count,cli.MAX_RECONCILE_PASSES)
   # The final event written during the last pass stays intact on disk for the timer.
   self.assertEqual(sorted(p.name for p in pending.glob('*.json')),[f'{cli.MAX_RECONCILE_PASSES}.json'])
   ops._run.assert_not_called()

 def test_explicit_kernel_preserves_unprocessed_preexisting_and_concurrent_events(self):
  ops=Mock(assert_transaction_idle=Mock(),platform=SimpleNamespace(package_provider='rpm'))
  worker=Mock(ops=ops)
  with tempfile.TemporaryDirectory() as temp:
   pending=Path(temp)/'pending';pending.mkdir()
   (pending/'6.10.json').write_text('{"action":"add","queued":1.0}')
   (pending/'6.11.json').write_text('{"action":"add","queued":1.0}')
   (pending/'userspace.json').write_text('{"action":"changed","queued":1.0}')
   calls=[]
   def during_explicit(kernel,**kwargs):
    calls.append(kernel)
    if len(calls)==1:
     (pending/'6.12.json').write_text('{"action":"add","queued":2.0}')
    return {'state':'ready','kernel':kernel}
   worker.reconcile.side_effect=during_explicit
   with patch.object(cli,'STATE',temp),patch.object(cli,'checked_path'),patch.object(cli,'Reconciler',return_value=worker),patch.object(cli,'installed_kernels',return_value=['6.10','6.11','6.12']),contextlib.redirect_stdout(io.StringIO()):
    self.assertEqual(cli.main(['reconcile','--kernel','6.10'],explicit=True),0)
   # Explicit --kernel reconciles only once for 6.10, consumes only 6.10.json, and leaves
   # pre-existing (6.11.json, userspace.json) and concurrent (6.12.json) events intact.
   self.assertEqual(calls,['6.10'])
   self.assertEqual(sorted(p.name for p in pending.glob('*.json')),['6.11.json','6.12.json','userspace.json'])
   # If the targeted kernel event itself is updated mid-run, it is also preserved.
   (pending/'6.10.json').write_text('{"action":"add","queued":3.0}')
   calls.clear()
   def update_target(kernel,**kwargs):
    calls.append(kernel)
    tmp=pending/'6.10.json.tmp'
    tmp.write_text('{"action":"add","queued":4.0}')
    tmp.replace(pending/'6.10.json')
    return {'state':'ready','kernel':kernel}
   worker.reconcile.side_effect=update_target
   with patch.object(cli,'STATE',temp),patch.object(cli,'checked_path'),patch.object(cli,'Reconciler',return_value=worker),patch.object(cli,'installed_kernels',return_value=['6.10','6.11','6.12']),contextlib.redirect_stdout(io.StringIO()):
    self.assertEqual(cli.main(['reconcile','--kernel','6.10'],explicit=True),0)
   self.assertEqual(calls,['6.10'])
   self.assertEqual(sorted(p.name for p in pending.glob('*.json')),['6.10.json','6.11.json','6.12.json','userspace.json'])
   # Subsequent automatic reconcile (without --kernel) still processes the latest kernel and drains the queue.
   calls.clear()
   worker.reconcile.side_effect=lambda kernel,**kwargs:(calls.append(kernel),{'state':'ready','kernel':kernel})[1]
   with patch.object(cli,'STATE',temp),patch.object(cli,'checked_path'),patch.object(cli,'Reconciler',return_value=worker),patch.object(cli,'installed_kernels',return_value=['6.10','6.11','6.12']),contextlib.redirect_stdout(io.StringIO()):
    self.assertEqual(cli.main(['reconcile']),0)
   self.assertEqual(calls,['6.12'])
   self.assertFalse(list(pending.glob('*.json')))

 def test_after_drift_reconciles_again_only_after_a_registration(self):
  for state,calls in (('registered',1),('failed',0),('p2p-required',0)):
   with self.subTest(state=state):
    worker=Mock();worker.reconcile.return_value={'state':'ready'}
    with patch('nvidia_vbios.driver_update.DriverUpdate') as update:
     update.return_value.auto_source.return_value={'state':state}
     result=cli.after_drift(worker,'6.10',{'state':'driver-drift','installed_driver':'615.78.08'})
    update.assert_called_once_with(worker.root,worker.ops)
    update.return_value.auto_source.assert_called_once_with('615.78.08')
    self.assertEqual(worker.reconcile.call_count,calls)
    if calls:  # never --select-default: a failed build rolls back to the normal entry, as the fail-safe left it
     worker.reconcile.assert_called_once_with('6.10')
    self.assertEqual(result['state'],'ready' if calls else 'driver-drift')
    self.assertEqual(result['source_fetch'],{'state':state})
