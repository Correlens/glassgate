#!/usr/bin/env python3
"""Isolated Match & Act playground. No external traffic or host service changes."""
import argparse,json,pathlib,subprocess,tempfile,time,threading,os,shutil,urllib.request
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
parser=argparse.ArgumentParser();parser.add_argument('--browser',action='store_true');parser.add_argument('--serve',action='store_true');parser.add_argument('--state-dir',default='');args=parser.parse_args()
root=pathlib.Path(__file__).resolve().parent.parent
ephemeral=not bool(args.state_dir)
base=pathlib.Path(args.state_dir) if args.state_dir else pathlib.Path(tempfile.mkdtemp(prefix='gg-match-act-'))
base.mkdir(parents=True,exist_ok=True);art=root/'dist/match-act';art.mkdir(parents=True,exist_ok=True)
requests=[]
class Handler(BaseHTTPRequestHandler):
 def do_POST(self):
  body=self.rfile.read(int(self.headers.get('Content-Length','0'))).decode();requests.append(body)
  self.send_response(200);self.send_header('Content-Type','application/json');self.end_headers();self.wfile.write(json.dumps({'received':body,'reply':'original'}).encode())
 def log_message(self,*a):pass
server=ThreadingHTTPServer(('127.0.0.1',19191),Handler);threading.Thread(target=server.serve_forever,daemon=True).start()
log=open(art/'daemon.log','w')
name='glassgate-match-act-playground'
# Debug rust-embed assets are loaded from source on disk, so mount the worktree too.
proc=subprocess.Popen(['docker','run','--rm','--name',name,'--network','host','--user',f'{os.getuid()}:{os.getgid()}','-v',f'{root}:{root}:ro','-v',f'{base}:/qa','rust:1.100-bookworm',str(root/'target/debug/glassgate'),'--no-banner','--config-dir','/qa/cfg','--cache-dir','/qa/cache','start','--ui-port','19090','--http-port','19080','--socks-port','0','--transparent-port','0'],stdout=log,stderr=log)
def api(path,body=None):
 req=urllib.request.Request('http://127.0.0.1:19090'+path,data=None if body is None else json.dumps(body).encode(),headers={'Authorization':'Bearer '+token,'Content-Type':'application/json'})
 with urllib.request.urlopen(req,timeout=15) as r:return json.load(r)
def send(body):
 return subprocess.check_output(['curl','--silent','--show-error','--noproxy','','--proxy','http://127.0.0.1:19080','http://127.0.0.1:19191/demo','--data',body],text=True)
def rules(rule_list):api('/api/rewrites',{'rules':rule_list})
try:
 for _ in range(100):
  if (base/'cfg/creds/ui.token').exists():break
  time.sleep(.1)
 token=(base/'cfg/creds/ui.token').read_text().strip()
 if ephemeral:
  # All mutations target only this isolated test environment.
  def save(r):return api('/api/rewrites',r)
  rule={'name':'Request local','enabled':True,'action':'respond','direction':'request','part':'body','pattern':'LOCAL','local_response':{'status':202,'headers':[['content-type','application/json'],['x-playground','local']],'body':'{"local":true}'}}
  saved=save(rule);rid=saved['rule']['id'];assert json.loads(send('LOCAL'))=={'local':True};assert requests==[],requests
  req=urllib.request.Request('http://127.0.0.1:19090/api/rewrites/'+rid,method='DELETE',headers={'Authorization':'Bearer '+token});urllib.request.urlopen(req).close()
  rule.update(name='Response local',direction='response',pattern='original',local_response={'status':201,'headers':[['content-type','application/json']],'body':'{"reply":"edited"}'})
  save(rule);assert json.loads(send('hello'))=={'reply':'edited'};assert requests==['hello']
  bad=dict(rule,local_response={'status':200,'headers':[['content-length','999']],'body':'x'})
  try:save(bad);raise AssertionError('Framing header accepted')
  except urllib.error.HTTPError as e:assert e.code==400
  flows=api('/api/flows?limit=20')['flows']; assert len(flows)>=2
  fid=flows[0]['id']; assert api('/api/flows/'+fid+'/classification',{'category':'ai_inference'})['ok']
  detail=api('/api/flows/'+fid)['flow']; assert detail['dissection']['category']=='ai_inference'
  assert detail['req_body_preview']=='hello' and 'original' in detail['resp_body_preview']
  print('PASS: request local bypass; response local replacement; invalid framing rejected; original capture preserved; category correction')
 if args.browser:
  from playwright.sync_api import sync_playwright
  with sync_playwright() as p:
   for engine in ['chromium','firefox']:
    browser=getattr(p,engine).launch(headless=True)
    for width in [390,1440,1920]:
     page=browser.new_page(viewport={'width':width,'height':900});errors=[];page.on('pageerror',lambda e:errors.append(str(e)))
     page.goto('http://127.0.0.1:19090/?token='+token)
     page.locator('[data-tab="rewrites"]').first.evaluate('(e)=>e.click()')
     page.locator('#btn-rewrite-new').click()
     page.locator('select').filter(has=page.locator('option[value="respond"]')).select_option('respond')
     page.get_by_label('Local response body',exact=True).wait_for()
     page.get_by_label('Rule Name',exact=True).fill('Browser local '+engine+str(width))
     page.get_by_label('Pattern',exact=True).fill('BROWSER')
     page.get_by_label('Local HTTP status',exact=True).fill('418')
     page.get_by_label('Local response body',exact=True).fill('{"browser":true}')
     page.get_by_role('button',name='Review & Save Rule',exact=True).click()
     page.get_by_role('button',name='Confirm & Save Rule',exact=True).click()
     page.wait_for_timeout(300)
     assert any(r.get('local_response',{}).get('status')==418 for r in api('/api/rewrites')['rules'])
     page.keyboard.press('Escape')
     page.locator('#btn-rewrite-new').evaluate('(e)=>e.click()')
     page.locator('select').filter(has=page.locator('option[value="respond"]')).select_option('respond')
     page.get_by_label('Local response body',exact=True).wait_for()
     page.screenshot(path=str(art/f'{engine}-{width}.png'),full_page=True)
     assert not errors,errors
     page.close()
    browser.close()
  print('PASS: Chromium/Firefox Match & Act editor at 390/1440/1920 px')
 if args.serve:
  print('Inspector: http://127.0.0.1:19090 (token available in '+str(base/'cfg/creds/ui.token')+')')
  print('Proxy: 127.0.0.1:19080; local upstream: 127.0.0.1:19191; Ctrl-C stops everything',flush=True)
  while True:time.sleep(1)
finally:
 subprocess.run(['docker','stop',name],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL);proc.wait(timeout=15);server.shutdown();log.close()
 if ephemeral:shutil.rmtree(base)
