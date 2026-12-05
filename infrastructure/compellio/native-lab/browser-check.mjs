import { spawn } from 'node:child_process';
import { mkdir, readFile, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';

const [browser, profile, address, planPath, evidenceDirectory] = process.argv.slice(2);
if (new URL(address).origin !== 'http://127.0.0.1:15100') {
  throw new Error('The browser check is limited to the approved Asset Explorer listener');
}
await mkdir(profile, { recursive: true });
const plan = planPath ? JSON.parse(await readFile(planPath, 'utf8')) : null;
const child = spawn(browser, [
  '--headless=new',
  '--remote-debugging-pipe',
  '--no-first-run',
  '--no-default-browser-check',
  '--disable-background-networking',
  '--disable-component-update',
  '--disable-extensions',
  '--disable-sync',
  '--disable-gpu',
  '--renderer-process-limit=1',
  '--js-flags=--max-old-space-size=96',
  '--user-data-dir=' + profile,
  ...(plan ? ['--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE localhost, EXCLUDE 127.0.0.1'] : []),
  'about:blank',
], { windowsHide: true, stdio: ['ignore', 'ignore', 'ignore', 'pipe', 'pipe'] });

const pending = new Map();
const network = [];
const failures = [];
const consoleErrors = [];
const pageErrors = [];
const blocked = [];
let policyError;
let messageId = 0;
let buffer = '';
let documentLoaded = false;

function cleanUrl(raw) {
  try {
    const parsed = new URL(raw);
    return parsed.origin + parsed.pathname;
  } catch {
    return raw.split('?')[0];
  }
}

function classify(message) {
  if (message.id && pending.has(message.id)) {
    const callbacks = pending.get(message.id);
    pending.delete(message.id);
    if (message.error) callbacks.reject(new Error(message.error.message));
    else callbacks.resolve(message.result);
    return;
  }
  const data = message.params;
  if (!data) return;
  if (message.method === 'Fetch.requestPaused') {
    const url = new URL(data.request.url);
    const method = data.request.method;
    const localDocument = url.origin === 'http://127.0.0.1:15100' && method === 'GET' &&
      !url.pathname.startsWith('/_next/image');
    const registryRead = url.origin === 'http://127.0.0.1:26060' &&
      ((url.pathname.startsWith('/api/v1/TAR/tarId/') && ['GET', 'OPTIONS'].includes(method)) ||
       (url.pathname === '/api/v1/TAR/find' && ['OPTIONS', 'POST'].includes(method)));
    const allow = localDocument || registryRead || ['data:', 'blob:'].includes(url.protocol);
    if (!allow) blocked.push({ url: cleanUrl(url.href), method, reason: 'outside the local browser test scope' });
    const action = allow ? 'Fetch.continueRequest' : 'Fetch.failRequest';
    const options = { requestId: data.requestId };
    if (!allow) options.errorReason = 'BlockedByClient';
    send(action, options, message.sessionId).catch(error => { policyError = error; });
    return;
  }
  if (message.method === 'Page.loadEventFired') documentLoaded = true;
  if (message.method === 'Network.responseReceived') {
    const evidence = { url: cleanUrl(data.response.url), type: data.type, status: data.response.status };
    if (plan) evidence.requestId = data.requestId;
    network.push(evidence);
  }
  if (message.method === 'Network.loadingFailed') failures.push({ type: data.type, error: data.errorText });
  if (message.method === 'Runtime.consoleAPICalled' && data.type === 'error') {
    consoleErrors.push(data.args.map((arg) => String(arg.value ?? arg.description ?? arg.type)).join(' ').slice(0, 350));
  }
  if (message.method === 'Runtime.exceptionThrown') {
    pageErrors.push(data.exceptionDetails.exception?.description?.slice(0, 350) ?? data.exceptionDetails.text);
  }
}

child.stdio[4].setEncoding('utf8');
child.stdio[4].on('data', (chunk) => {
  buffer += chunk;
  const frames = buffer.split('\0');
  buffer = frames.pop();
  for (const frame of frames) {
    if (frame) classify(JSON.parse(frame));
  }
});
child.stdio[3].on('error', () => {});
child.on('error', (error) => {
  for (const request of pending.values()) request.reject(error);
});
child.on('exit', (code) => {
  for (const request of pending.values()) request.reject(new Error('Browser exited with code ' + code));
});

function send(method, params = {}, sessionId = undefined) {
  const id = ++messageId;
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => {
      pending.delete(id);
      reject(new Error('Browser command timed out: ' + method));
    }, 10000);
    pending.set(id, {
      resolve: (result) => { clearTimeout(timer); resolve(result); },
      reject: (err) => { clearTimeout(timer); reject(err); },
    });
    child.stdio[3].write(JSON.stringify({ id, method, params, sessionId }) + '\0');
  });
}

async function inspect(sessionId) {
  const result = await send('Runtime.evaluate', {
    returnByValue: true,
    expression: '({route:location.pathname,title:document.title,ready:document.readyState,headings:[...document.querySelectorAll("h1,h2")].map(x=>x.innerText),text:document.body?.innerText.slice(0,7000)})',
  }, sessionId);
  return result.result.value;
}

async function registeredViews(sessionId) {
  await send('Emulation.setDeviceMetricsOverride', { width: 1220, height: 1020, deviceScaleFactor: 1, mobile: false }, sessionId);
  await send('Fetch.enable', { patterns: [{ urlPattern: '*', requestStage: 'Request' }] }, sessionId);
  const views = [];
  for (const view of plan.views) {
    const origin = new URL(address).origin;
    const url = new URL(view.path, origin);
    if (url.origin !== origin || !/^\/(?:asset\/[a-z0-9-]+)?$/.test(url.pathname)) {
      throw new Error('Unexpected Asset Explorer test path');
    }
    const [requestsAt, failuresAt, consoleAt, exceptionsAt, blocksAt] =
      [network.length, failures.length, consoleErrors.length, pageErrors.length, blocked.length];
    documentLoaded = false;
    await send('Page.navigate', { url: url.href }, sessionId);
    let page;
    let ready;
    for (let count = 0; count < 40; count++) {
      await delay(200);
      if (policyError) throw policyError;
      if (!documentLoaded) continue;
      page = await inspect(sessionId);
      ready = page?.route === url.pathname && page?.text?.includes(view.marker) &&
        network.slice(requestsAt).some(row => row.url === view.registryUrl && row.status === view.expectedStatus);
      if (ready) break;
    }
    await delay(550);
    page = await inspect(sessionId);
    const requests = network.slice(requestsAt);
    const registryResponses = [];
    for (const response of requests.filter(row => row.url === view.registryUrl && row.status !== 204)) {
      let body = null;
      const fetched = await send('Network.getResponseBody', { requestId: response.requestId }, sessionId).catch(() => null);
      if (fetched && fetched.body.length <= 262144) {
        body = fetched.base64Encoded ? Buffer.from(fetched.body, 'base64').toString('utf8') : fetched.body;
      }
      registryResponses.push({ ...response, body });
    }
    const exceptionList = pageErrors.slice(exceptionsAt);
    const matchedEnvelope = view.version === undefined || registryResponses.some(response => {
      if (response.status !== 200 || !response.body) return false;
      const tar = JSON.parse(response.body);
      return tar.id === view.tarId && tar.receipt === view.receipt &&
        tar.version === view.version && tar.checksum === view.checksum;
    });
    const documentOk = requests.some(row => row.url === url.href && row.type === 'Document' && row.status === 200);
    const versionVisible = view.version === undefined ||
      (page?.text?.includes(view.checksum) && new RegExp('(?:^|\\n)Version\\s+' + view.version + '(?:\\s|$)').test(page?.text));
    const passed = Boolean(ready && documentOk && matchedEnvelope && versionVisible && exceptionList.length === 0);
    const image = view.screenshot;
    if (image) {
      if (!/^EXPLORER_[A-Z]+\.jpg$/.test(image)) throw new Error('Unexpected screenshot name');
      const screenshot = await send('Page.captureScreenshot', { format: 'jpeg', quality: 84 }, sessionId);
      await writeFile(join(evidenceDirectory, image), Buffer.from(screenshot.data, 'base64'));
    }
    views.push({ name: view.name, passed, page, network: requests, registryResponses, matchedEnvelope,
      versionVisible, screenshot: image, failures: failures.slice(failuresAt), blocked: blocked.slice(blocksAt),
      consoleErrors: consoleErrors.slice(consoleAt), pageErrors: exceptionList });
  }
  console.log(JSON.stringify({ passed: views.every(view => view.passed), views }));
  if (views.some(view => !view.passed)) process.exitCode = 1;
}

try {
  const { targetInfos } = await send('Target.getTargets');
  const target = targetInfos.find((item) => item.type === 'page');
  if (!target) throw new Error('No browser page is available');
  const { sessionId } = await send('Target.attachToTarget', { targetId: target.targetId, flatten: true });
  for (const domain of ['Network', 'Page', 'Runtime']) await send(domain + '.enable', {}, sessionId);
  if (plan) {
    await registeredViews(sessionId);
  } else {
    await send('Page.navigate', { url: address }, sessionId);
    for (let n = 0; n < 30 && !documentLoaded; n++) await delay(200);
    await delay(1800);
    const result = await send('Runtime.evaluate', {
      returnByValue: true,
      expression: '({title:document.title, ready:document.readyState, headings:[...document.querySelectorAll("h1,h2")].map(x=>x.innerText).slice(0,8), text:document.body.innerText.slice(0,375)})',
    }, sessionId);
    const page = result.result.value;
    const hasRealDocument = network.some((row) => row.url === address && row.type === 'Document' && row.status === 200);
    const passed = Boolean(hasRealDocument && page?.title && page?.text && pageErrors.length === 0);
    console.log(JSON.stringify({ passed, page, network, failures, consoleErrors, pageErrors }));
    if (!passed) process.exitCode = 1;
  }
} finally {
  if (child.exitCode === null) {
    await send('Browser.close').catch(() => {});
    if (child.exitCode === null) child.kill();
  }
}
