// Build web first. All API responses are local fixtures.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const http = require('node:http');
const path = require('node:path');
const {chromium} = require('playwright');

const root = path.resolve(__dirname, '../web/dist');
const server = http.createServer((req, res) => {
  const pathname = new URL(req.url, 'http://localhost').pathname;
  const file = path.resolve(root, pathname === '/admin/settings' ? 'pages/admin_settings.html' : '.' + pathname);
  if (!file.startsWith(root + path.sep) || !fs.existsSync(file)) {
    res.writeHead(404).end();
    return;
  }
  const types = {'.html': 'text/html; charset=utf-8', '.js': 'text/javascript', '.css': 'text/css'};
  res.setHeader('Content-Type', types[path.extname(file)] || 'application/octet-stream');
  fs.createReadStream(file).pipe(res);
});

(async () => {
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  const browser = await chromium.launch({headless: true, executablePath: process.env.NEKOPASS_BROWSER});
  try {
    const page = await browser.newPage();
    const writes = [];
    const errors = [];
    page.on('pageerror', error => errors.push(error.message));
    let settings = {
      site_name: '服务端配置', captcha_mode: 'image', agent_port: 19443, agent_transport: 'plain',
      target_deny_cidrs: ['127.0.0.0/8'], proxy_trusted_cidrs: ['192.0.2.5/32'],
      smtp: {host: 'mail.example.test', security: 'starttls', port: 587},
      telegram: {enabled: false, token: 'fixture', admin_ids: [42], notification_chat_ids: [-43], statistics_days: 7},
    };
    let reads = 0;
    let receivedFirstRead;
    let releaseFirstRead;
    const firstRead = new Promise(resolve => { receivedFirstRead = resolve });
    const allowFailure = new Promise(resolve => { releaseFirstRead = resolve });
    await page.route('**/api/v1/**', async route => {
      const req = route.request();
      const endpoint = new URL(req.url()).pathname;
      if (endpoint === '/api/v1/me') return route.fulfill({json: {id: 1, username: 'fixture', is_admin: true}});
      if (endpoint !== '/api/v1/admin/settings') return route.fulfill({json: {site_name: 'Nekopass', supported: false}});
      if (req.method() === 'PUT') {
        settings = req.postDataJSON();
        writes.push(settings);
        return route.fulfill({json: {ok: true}});
      }
      reads++;
      if (reads === 1) {
        receivedFirstRead();
        await allowFailure;
        return route.fulfill({status: 503, json: {error: '数据库暂不可用'}});
      }
      if (reads === 2) return route.fulfill({json: {settings: {}}});
      if (reads === 4) return route.fulfill({status: 503, json: {error: '刷新配置失败'}});
      return route.fulfill({json: {settings, api_key_configured: false, agent_listener: null, telegram_status: {state: 'disabled'}}});
    });

    const save = page.getByRole('button', {name: '保存设置', exact: true});
    const siteName = page.getByText('站点名称', {exact: true}).locator('..').locator('input');
    const assertBlocked = async () => {
      await page.locator('.page-content-loading .el-skeleton').waitFor();
      assert.equal(await save.count(), 0);
      assert.equal(await siteName.count(), 0);
    };
    await page.goto('http://127.0.0.1:' + server.address().port + '/admin/settings');
    await firstRead;
    await assertBlocked();
    releaseFirstRead();
    await page.getByText('数据库暂不可用', {exact: true}).waitFor();
    await assertBlocked();
    assert.equal(writes.length, 0);

    const retry = page.getByRole('button', {name: '重试', exact: true});
    await retry.click();
    await page.getByText('系统设置响应不完整', {exact: true}).waitFor();
    await assertBlocked();
    assert.equal(writes.length, 0);

    await retry.click();
    await siteName.waitFor();
    assert.equal(await siteName.inputValue(), '服务端配置');
    await siteName.fill('已修改的站点');
    await save.first().click();
    await page.getByText('刷新配置失败', {exact: true}).waitFor();
    await assertBlocked();
    assert.equal(writes.length, 1);
    assert.equal(writes[0].site_name, '已修改的站点');
    assert.equal(writes[0].agent_port, 19443);
    assert.deepEqual(writes[0].target_deny_cidrs, ['127.0.0.0/8']);
    assert.deepEqual(writes[0].telegram.admin_ids, [42]);

    await retry.click();
    await siteName.waitFor();
    assert.equal(await siteName.inputValue(), '已修改的站点');
    assert.deepEqual(errors, []);
    console.log('PASS settings loading, read failures, retry, and save');
  } finally {
    await browser.close();
    await new Promise(resolve => server.close(resolve));
  }
})().catch(error => { console.error(error); server.close(); process.exitCode = 1 });
