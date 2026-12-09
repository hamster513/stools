import base64
import json
import os
import subprocess
import sys
import unittest
from email.message import Message
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).parents[1] / 'web_stack_fingerprint'))
from scanner import Settings, normalize_technologies, scan_urls
from fingerprint import Config


class DepthTests(unittest.TestCase):
    def test_discovered_pages_are_bounded_same_origin_and_read_only(self):
        from page_discovery import page_links
        html = """<a href='/about'>About</a><a href='/about#team'>Team</a><a href='/login'>Login</a>
        <a href='/logout'>Exit</a><a href='/delete/7'>Delete</a><a href='/api/reset'>API</a>
        <a href='/news?page=2'>query</a><a href='https://outside.test/'>External</a>
        <a href='https://same.test:8443/path'>Port</a><a href='/download.zip'>File</a>"""
        self.assertEqual(page_links(html, 'https://same.test/', ['/contact', '/about']),
                         ['https://same.test/about', 'https://same.test/login', 'https://same.test/contact'])

    def test_versions_in_distinct_resources_are_not_conflicting(self):
        records = [{'name': 'jQuery', 'version': v, 'categories': ['JavaScript libraries'],
                    'evidence': [{'source': 'retirejs', 'resource': url, 'version': v, 'kind': 'file'}]}
                   for v, url in [('1.12.4', 'https://site.test/legacy.js'), ('3.7.1', 'https://site.test/new.js')]]
        item = normalize_technologies({'retirejs': {'technologies': records}}, True, 'https://site.test/')[0]
        self.assertEqual(item['version_conflicts'], [])
        self.assertEqual(item['versions'], ['1.12.4', '3.7.1'])
        self.assertEqual({x['resource'] for x in item['version_observations']},
                         {'https://site.test/legacy.js', 'https://site.test/new.js'})

    def test_sourcemap_only_explicit_package_versions_have_evidence(self):
        from web_resources import source_map_versions
        raw = json.dumps({'version': 3, 'sources': ['webpack:///node_modules/react/package.json',
               'webpack:///node_modules/jquery/index.js'], 'sourcesContent': [json.dumps({'name': 'react', 'version': '18.3.1'}), 'code without version']}).encode()
        found = source_map_versions(raw, 'https://site.test/app.js.map', 'https://site.test/app.js')
        self.assertEqual([(x['name'], x['version']) for x in found], [('React', '18.3.1')])
        self.assertEqual(found[0]['evidence'][0]['kind'], 'source_map')
        self.assertEqual(source_map_versions(b'not-json', 'https://site.test/a.map', 'https://site.test/a.js'), [])

    def test_crawl_adds_second_page_without_losing_provenance(self):
        visited=[]
        def get(url, budget, *args, **kwargs):
            visited.append(url); budget.total += 1
            h=Message(); h['Content-Type']='text/html'
            body=b'<a href="/about">About</a><a href="/logout">Exit</a>' if url.endswith('/') else b'<meta name="generator" content="WordPress 6.7.1">'
            return {'status':200,'body':body,'headers':h}
        def replay(response, settings):
            return {'tools': {'httpx': {'technologies': ['WordPress:6.7.1'] if b'WordPress' in response['body'] else []}}}
        config=Settings(request=Config(min_interval_seconds=0), enable_browser=False, enable_retirejs=False, max_pages_per_target=5)
        with patch('scanner._scoped_get', side_effect=get):
            report=scan_urls(['https://site.test/'],config,replay=replay)
        site=report['sites'][0]
        self.assertEqual(visited,['https://site.test/','https://site.test/about'])
        self.assertEqual(site['final_url'],'https://site.test/')
        self.assertEqual(site['pages'][0]['final_url'],'https://site.test/about')
        self.assertEqual(site['pages'][0]['technologies'][0]['name'],'WordPress')
        self.assertEqual(site['pages'][0]['technologies'][0]['version_observations'][0]['page'],'https://site.test/about')
        self.assertEqual(site['scan_metrics']['http_requests'],2)


    def test_broker_resource_policy_blocks_methods_actions_and_scope(self):
        import time
        from scanner import _resource_fetcher
        from fingerprint import Budget
        config=Settings(request=Config(min_interval_seconds=0))
        site={'scan_metrics': {'http_requests':0, 'bytes_downloaded':0}, 'errors':[], 'resource_requests':[]}
        fetch=_resource_fetcher('https://site.test/',Budget(config.request),site,config,{'site.test'},time.monotonic(),[])
        with patch('scanner._scoped_get') as get:
            for request in [
                {'url':'https://site.test/api', 'method':'POST','resource_type':'fetch'},
                {'url':'https://outside.test/a.js', 'method':'GET','resource_type':'script'},
                {'url':'https://site.test/logout','method':'GET','resource_type':'fetch'},
                {'url':'https://site.test:8443/a.js','method':'GET','resource_type':'script'},
                {'url':'http://site.test/a.js','method':'GET','resource_type':'script'},
                {'url':'https://user:password@site.test/a.js','method':'GET','resource_type':'script'},
            ]:
                self.assertIn('error',fetch(request))
            get.assert_not_called()

    def test_page_limit_and_shared_request_budget(self):
        visited=[]
        def get(url,budget,*args,**kwargs):
            visited.append(url);budget.total+=1
            h=Message();h['Content-Type']='text/html'
            return {'status':200,'headers':h,'body':b'<a href="/one">1</a><a href="/two">2</a><a href="/three">3</a>'}
        config=Settings(request=Config(min_interval_seconds=0,max_requests_per_site=2), enable_browser=False,enable_retirejs=False)
        with patch('scanner._scoped_get',side_effect=get):
            report=scan_urls(['https://site.test/'],config,replay=lambda *args:{'tools':{}})
        self.assertEqual(visited,['https://site.test/','https://site.test/one'])
        self.assertEqual(report['sites'][0]['scan_metrics']['http_requests'],2)
        self.assertIn('page_collection_limit',report['sites'][0]['errors'])



@unittest.skipUnless(os.environ.get('STOOLS_TEST_BROWSER') == '1', 'Browser test image required')
class DynamicBrowserTests(unittest.TestCase):
    def test_dynamic_module_css_and_get_json_reach_runtime(self):
        from replay_runner import _render_browser
        body=b"""<html><body><script type='module'>
        import('/chunk.js').then(async m=>{const r=await fetch('/config.json');const d=await r.json();
        window.React={version:d.version};document.body.innerHTML='<a href="/dynamic">next</a>';
        let c=document.createElement('link');c.rel='stylesheet';c.href='/theme.css';document.head.append(c);});
        </script></body></html>"""
        seen=[]
        def fetch(req):
            seen.append(req)
            u=req['url']
            content,kind = (b'export const ready=true;', 'application/javascript') if u.endswith('/chunk.js') else ((b'{"version":"18.3.1"}', 'application/json') if u.endswith('/config.json') else (b'body{color:red}', 'text/css'))
            return {'status':200,'content_type':kind,'body_b64':base64.b64encode(content).decode()}
        with patch('replay_runner.request_resource', side_effect=fetch):
            result=_render_browser({'original_url':'https://site.test/','network_broker':True,'enthec':True},body,15)
        self.assertNotIn('error',result,result)
        self.assertEqual({x['url'] for x in seen}, {'https://site.test/chunk.js','https://site.test/config.json','https://site.test/theme.css'})
        self.assertIn('https://site.test/dynamic',result['links'])
        self.assertTrue(any(x.get('value')=='18.3.1' for x in result['observations']['signals']))
        self.assertEqual(result['scripts'][0]['url'],'https://site.test/chunk.js')


    @unittest.skipUnless(os.environ.get('STOOLS_TEST_NAMESPACE') == '1', 'Linux user/network namespace required')
    def test_parent_child_broker_and_crawl_with_real_browser(self):
        import threading
        from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
        paths=[]
        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                paths.append(self.path)
                if self.path=='/chunk.js': body=b'export const ready=true;';kind='application/javascript'
                elif self.path=='/config.json': body=b'{"version":"18.3.1"}';kind='application/json'
                elif self.path=='/about': body=b'<meta name="generator" content="WordPress 6.7.1">';kind='text/html'
                else:
                    body=b"<html><body><script type='module'>import('/chunk.js').then(async()=>{const r=await fetch('/config.json');window.React={version:(await r.json()).version};document.body.insertAdjacentHTML('beforeend','<a href=\"/about\">About</a>');});</script></body></html>"
                    kind='text/html'
                self.send_response(200);self.send_header('Content-Type',kind);self.send_header('Content-Length',str(len(body)));self.end_headers();self.wfile.write(body)
            def log_message(self,*args): pass
        server=ThreadingHTTPServer(('127.0.0.1',0),Handler)
        thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
        try:
            settings=Settings(request=Config(min_interval_seconds=0,max_requests_per_site=15,max_total_requests=20,max_script_fetches=5),
                allowed_cidrs=('127.0.0.0/8',),enable_httpx=False,enable_whatweb=False,tool_timeout_seconds=15)
            report=scan_urls([f'http://127.0.0.1:{server.server_port}/'],settings)
            site=report['sites'][0]
            self.assertEqual(site['scan_status'],'completed',site.get('errors'))
            self.assertEqual(next(t for t in site['technologies'] if t['name']=='React')['version'],'18.3.1')
            self.assertTrue(any(t['name']=='WordPress' for t in site['pages'][0]['technologies']))
            self.assertEqual(paths,['/','/chunk.js','/config.json','/about'])
        finally: server.shutdown();server.server_close()


if __name__ == '__main__': unittest.main()
