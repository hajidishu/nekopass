// Build web first. Requests use fixtures and never contact Cloudflare.
const {chromium}=require('playwright');
const assert=require('node:assert/strict');
const http=require('node:http');
const fs=require('node:fs');
const path=require('node:path');
const root=path.resolve(__dirname,'../web/dist');
const server=http.createServer((req,res)=>{
 let name=new URL(req.url,'http://localhost').pathname;
 if(name==='/admin/nodes/6/ddns')name='/pages/admin_node_ddns.html';
 const file=path.resolve(root,'.'+name);
 if(!file.startsWith(root+path.sep)||!fs.existsSync(file)){res.writeHead(404);res.end();return}
 res.setHeader('Content-Type',({'.html':'text/html; charset=utf-8','.js':'text/javascript; charset=utf-8','.css':'text/css','.svg':'image/svg+xml'})[path.extname(file)]||'application/octet-stream');
 fs.createReadStream(file).pipe(res);
});
(async()=>{
 await new Promise(resolve=>server.listen(0,'127.0.0.1',resolve));
 let browser;
 try{
  browser=await chromium.launch({headless:true,...(process.env.NEKOPASS_BROWSER?{executablePath:process.env.NEKOPASS_BROWSER}:{})});
  // Simulate an existing configuration without the new fields.
  let saved={enabled:true,provider:'cloudflare',record_name:'node.example.test',zone_id:'a'.repeat(32),token:'fixture-token',ipv4:true,ipv6:false,interval_seconds:300,ttl:300,ipv4_url:'https://ip4.example.test',ipv6_url:'https://ip6.example.test'};
  let version=40,extra=null;
  const writes=[],errors=[];
  const page=await browser.newPage();page.on('pageerror',e=>errors.push(e.message));
  await page.route('**/api/v1/**',async route=>{
   const request=route.request(),endpoint=new URL(request.url()).pathname;
   if(endpoint.endsWith('/me'))return route.fulfill({json:{id:1,username:'fixture',is_admin:true}});
   if(endpoint.endsWith('/ddns/preview')){
    const {config}=request.postDataJSON()
    if(config)assert.equal(config.token,'')
    return route.fulfill({json:config?(config.ipv6?{error:'模拟查询失败'}:{ip:'203.0.113.4',local_ip:'10.0.0.1',device:'eth0'}):{addresses:[
      {device:'eth0',ip:'10.0.0.1',local:true},{device:'eth1',ip:'10.0.0.2',local:true},
      {device:'eth0',ip:'203.0.113.8'},{device:'eth0',ip:'2001:db8::7'}
    ]}})
   }
   if(endpoint.endsWith('/ddns/2')&&request.method()==='DELETE'){
    extra=null
    return route.fulfill({json:{deleted:true}})
   }
   if(endpoint.endsWith('/ddns')&&request.method()==='POST'){
    extra={task_id:2,config:request.postDataJSON(),generation:1,status:{state:'ok',ipv4:'203.0.113.4'}}
    return route.fulfill({json:{task_id:2,generation:1}})
   }
   if(endpoint.endsWith('/ddns')||endpoint.endsWith('/ddns/0')){
    if(request.method()==='PUT'){saved=request.postDataJSON();writes.push(structuredClone(saved));return route.fulfill({json:{generation:2}})}
    return route.fulfill({json:{node_id:6,node_name:'DDNS 测试节点',protocol_version:version,online:true,tasks:[{task_id:0,config:saved,generation:1,status:{state:"ok",ipv4:"203.0.113.4"}},...(extra?[extra]:[])],config:saved,generation:1,status:{state:'ok'},status_received_at:null}});
   }
   return route.fulfill({json:{site_name:'Nekopass'}});
  });
  const field=label=>page.getByText(label,{exact:true}).locator('..');
  async function selectSource(label){await field('IP 获取方式').locator('.el-select').click();await page.getByRole('option',{name:label,exact:true}).click()}
  const filter=page.getByRole('checkbox',{name:'忽略内网 IP 和回环地址',exact:true});
  const filterLabel=page.locator('.el-checkbox').filter({hasText:'忽略内网 IP 和回环地址'});
  await page.goto('http://127.0.0.1:'+server.address().port+'/admin/nodes/6/ddns');
  const edit=()=>page.getByRole('button',{name:'编辑',exact:true}).click()
  await edit()
  await page.getByText('IPv4 获取地址',{exact:true}).waitFor();
  assert.equal(await page.getByText('使用此域名',{exact:true}).count(),0);
  assert.equal(await filterLabel.isVisible(),false);
  await selectSource('通过网卡获取');
  assert.equal(await filter.isChecked(),true);
  assert.equal(await page.getByText('IPv4 获取地址',{exact:true}).isVisible(),false);
  assert.equal(await page.getByText('IPv6 获取地址',{exact:true}).isVisible(),false);
  await filterLabel.click();assert.equal(await filter.isChecked(),false);
  const persisted=page.waitForResponse(r=>r.request().method()==='PUT'&&r.url().endsWith('/ddns/0'));
  await page.getByRole('button',{name:'保存并下发',exact:true}).click();await persisted;
  assert.equal(writes[0].ip_source,'interface');assert.equal(writes[0].ignore_private_ips,false);
  assert.equal(writes[0].ipv4_url,'https://ip4.example.test');
  assert.equal('use_for_ingress' in writes[0],false);
  assert.equal('use_for_egress' in writes[0],false);
  await page.reload();await edit();await filterLabel.waitFor();
  assert.equal(await filter.isChecked(),false);
  await selectSource('通过公网 API 查询');
  assert.equal(await filterLabel.isVisible(),false);
  assert.equal(await field('IPv4 获取地址').locator('input').inputValue(),'https://ip4.example.test');
  assert.equal(await field('IPv6 获取地址').count(),0)
  assert.equal(await field('网络接口').count(),0)
  const chooseAddress=async (name,label='源地址选择')=>{
   await field(label).locator('.el-select').click()
   await page.getByRole('option',{name,exact:true}).click()
  }
  const privateRow=page.getByRole('row').filter({hasText:'10.0.0.1'})
  const publicRow=page.getByRole('row').filter({hasText:'203.0.113.8'})
  await chooseAddress('按序号选择')
  await field('网络接口').locator('.el-select').click()
  await page.getByRole('option',{name:'eth0',exact:true}).click()
  assert.equal(await filterLabel.count(),0)
  assert.equal(await privateRow.getByRole('radio').isDisabled(),false)
  assert.equal(await field('IP 序号').locator('input').inputValue(),'1')
  await chooseAddress('指定 IP')
  assert.equal(await field('网络接口').count(),0)
  await field('本地源 IP').locator('.el-select').click()
  await page.getByRole('option',{name:'eth0 · 10.0.0.1'}).click()
  await selectSource('通过网卡获取')
  assert.equal(await field('本地源 IP').count(),0)
  await field('地址选择').locator('.el-select').click()
  assert.equal(await page.getByRole('option',{name:'指定 IP'}).count(),0)
  await page.getByRole('option',{name:'按序号选择'}).click()
  await field('网络接口').locator('.el-select').click()
  await page.getByRole('option',{name:'eth0',exact:true}).click()
  assert.equal(await filter.isChecked(),false)
  await filterLabel.click()
  assert.equal(await privateRow.getByRole('radio').isDisabled(),true)
  assert.equal((await publicRow.getByRole('cell').first().innerText()).trim(),'2')
  assert.equal(await field('IP 序号').locator('input').inputValue(),'2')
  assert.equal(await page.getByText(/已过滤|已被过滤|请更换序号|请取消勾选/).count(),0)
  await publicRow.click()
  await filterLabel.click()
  assert.equal(await field('IP 序号').locator('input').inputValue(),'2')
  await selectSource('通过公网 API 查询')
  assert.equal(await field('网络接口').count(),0)
  await page.getByRole('button',{name:'测试获取 IP'}).click()
  await page.locator('.el-alert').filter({hasText:/IPv4.*203[.]0[.]113[.]4/}).waitFor()
  await page.getByText('IPv6 / AAAA',{exact:true}).click()
  assert.equal(await field('IPv6 获取地址').locator('input').inputValue(),'https://ip6.example.test')
  assert.equal(await field('IPv4 获取地址').count(),0)
  await page.getByRole('button',{name:'测试获取 IP'}).click()
  await page.locator('.el-alert').filter({hasText:/IPv6.*模拟查询失败/}).waitFor()
  assert.equal(await page.locator('.el-alert').filter({hasText:/IPv4.*203/}).count(),0)
  await selectSource('跟随自动换 IP')
  assert.equal(await field('网络接口').count(),0)
  assert.equal(await field('IPv6 获取地址').count(),0)
  assert.equal(await field('源地址选择').count(),0)
  await page.getByRole('button',{name:'取消',exact:true}).click()
  await page.getByRole('button',{name:/添加 DDNS/}).click()
  await field('记录域名').locator('input').fill('second.example.test')
  assert.equal(await page.getByText('复用现有凭证',{exact:true}).count(),0)
  const token=field('Cloudflare API Token').locator('input')
  await token.fill('fixture')
  const option=page.getByRole('option',{name:/node.example.test/})
  await option.waitFor()
  assert.equal(await token.getAttribute('type'),'password')
  assert.equal((await option.innerText()).includes('fixture-token'),false)
  await option.click()
  assert.equal(await token.inputValue(),'fixture-token')
  const zone=field('Zone ID').locator('input')
  assert.equal(await zone.inputValue(),'a'.repeat(32))
  await zone.fill('b'.repeat(32))
  await token.fill('fixture')
  await option.click()
  assert.equal(await zone.inputValue(),'b'.repeat(32))
  await page.getByRole('button',{name:'保存并下发',exact:true}).click()
  await page.getByText('second.example.test',{exact:true}).waitFor()
  assert.equal(extra.config.ipv4,true)
  assert.equal(extra.config.ipv6,false)
  assert.equal(extra.config.token,'fixture-token')
  assert.equal(await page.getByText('与其他任务的 IP 相同').count(),0)
  await page.getByRole('button',{name:'删除',exact:true}).last().click()
  await page.locator('.el-message-box .el-button--primary').click()
  await page.getByText('second.example.test',{exact:true}).waitFor({state:'hidden'})
  assert.equal(extra,null)
  version=29;await page.reload();
  await page.getByText('请先升级节点端以使用多 IP DDNS 和地址测试。',{exact:true}).waitFor();
  assert.deepEqual(errors,[]);
  console.log('PASS DDNS source switching, filter persistence, legacy defaults and upgrade feedback');
 }finally{if(browser)await browser.close();await new Promise(resolve=>server.close(resolve))}
})().catch(error=>{console.error(error);process.exitCode=1});
