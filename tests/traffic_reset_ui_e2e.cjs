// Build web first. Uses local API fixtures.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const http = require('node:http');
const path = require('node:path');
const {chromium} = require('playwright');

const root = path.resolve(__dirname, '../web/dist');
const server = http.createServer((req, res) => {
  const pathname = new URL(req.url, 'http://localhost').pathname;
  const file = path.resolve(root, pathname === '/admin/users' ? 'pages/admin_users.html' : '.' + pathname);
  if (!file.startsWith(root + path.sep) || !fs.existsSync(file)) return res.writeHead(404).end();
  const types = {'.html': 'text/html; charset=utf-8', '.js': 'text/javascript', '.css': 'text/css'};
  res.setHeader('Content-Type', types[path.extname(file)] || 'application/octet-stream');
  fs.createReadStream(file).pipe(res);
});

(async () => {
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  let browser;
  try {
    browser = await chromium.launch({headless: true, executablePath: process.env.NEKOPASS_BROWSER});
    const page = await browser.newPage({timezoneId: 'Asia/Shanghai'});
    const writes = [];
    const user = {
      id: 2, username: 'recurring@example.test', enabled: true, plan_id: 1, plan_name: '月付套餐',
      expires_at: '2035-07-01T00:00:00+08:00', next_reset_at: '2035-05-01T00:00:00+08:00',
      can_adjust_reset: true, resources_revision: 25, node_group_ids: [], rule_count: 0,
      traffic_bytes: 1048576, quota_bytes: 1073741824, speed_mbps: 0, max_rules: 0,
      max_connections: 0, ip_limit: 0, rule_speed_mbps: 0, rule_ip_limit: 0, rule_connection_limit: 0,
    };
    await page.route('**/api/v1/**', async route => {
      const request = route.request();
      const endpoint = new URL(request.url()).pathname;
      if (request.method() === 'PUT') {
        const data = request.postDataJSON();
        writes.push({endpoint, data});
        if (endpoint.endsWith('/traffic-reset')) {
          user.next_reset_at = data.next_reset_at;
          user.resources_revision++;
          return route.fulfill({json: {next_reset_at: user.next_reset_at, resources_revision: user.resources_revision}});
        }
        return route.fulfill({json: {id: user.id}});
      }
      if (endpoint.endsWith('/me')) return route.fulfill({json: {id: 1, username: 'admin', is_admin: true}});
      if (endpoint.endsWith('/admin/users')) return route.fulfill({json: [user, {
        ...user, id: 3, username: 'onetime@example.test', can_adjust_reset: false, expires_at: null, next_reset_at: null,
      }]});
      if (endpoint.endsWith('/admin/plans')) return route.fulfill({json: [{id: 1, name: '月付套餐', enabled: true}]});
      if (endpoint.endsWith('/admin/node-groups')) return route.fulfill({json: []});
      return route.fulfill({json: {site_name: 'Nekopass', supported: false}});
    });
    await page.goto(`http://127.0.0.1:${server.address().port}/admin/users`);
    const onetime = page.getByRole('row').filter({hasText: 'onetime@example.test'});
    await onetime.getByRole('button', {name: '编辑', exact: true}).click();
    assert.equal(await page.getByRole('button', {name: '保存重置时间', exact: true}).count(), 0);
    await page.getByRole('button', {name: '取消', exact: true}).click();

    const recurring = page.getByRole('row').filter({hasText: 'recurring@example.test'});
    await recurring.getByRole('button', {name: '编辑', exact: true}).click();
    const resetButton = page.getByRole('button', {name: '保存重置时间', exact: true});
    assert.equal(await resetButton.isDisabled(), true);
    const date = page.getByRole('combobox', {name: '下次流量重置时间'});
    await date.fill('2035-05-10 08:30:00');
    await date.press('Enter');
    await page.getByRole('button', {name: '保存用户', exact: true}).click();
    await page.getByText('下次流量重置时间尚未保存', {exact: false}).waitFor();
    await page.getByRole('button', {name: '返回编辑', exact: true}).click();
    assert.equal(writes.length, 0);
    assert.equal(await date.inputValue(), '2035-05-10 08:30:00');
    await resetButton.click();
    await page.getByText('下次流量重置时间已保存', {exact: true}).waitFor();
    assert.deepEqual(writes, [{
      endpoint: '/api/v1/admin/users/2/traffic-reset',
      data: {next_reset_at: '2035-05-10T00:30:00.000Z', expected_resources_revision: 25},
    }]);
    assert.equal(await date.inputValue(), '2035-05-10 08:30:00');
    await page.getByRole('button', {name: '保存用户', exact: true}).click();
    await page.getByText('用户已保存', {exact: true}).waitFor();
    assert.equal(writes[1].data.expected_resources_revision, 26);
    assert.equal(writes[1].data.next_reset_at, undefined);
    assert.equal(writes[1].data.expires_at, undefined);
    assert.equal(writes[1].data.traffic_bytes, undefined);
    console.log('Traffic reset editor exposes the date for recurring users and saves it independently.');
  } finally {
    if (browser) await browser.close();
    server.close();
  }
})().catch(error => { console.error(error); process.exitCode = 1; });
