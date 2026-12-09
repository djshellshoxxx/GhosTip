import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import vm from 'node:vm';
const html=readFileSync('index.html','utf8');
const js=readFileSync('assets/demo.js','utf8');
test('no fiat checkout or legacy payment gateways',()=>{assert.doesNotMatch(html,/stripe\.com|paypal\.com|squareup\.com|checkout\.stripe/);assert.match(html,/No fiat payment rails/);});
test('not a live-payment product',()=>{assert.match(html,/No wallet connections, transaction submission/);assert.doesNotMatch(js,/sendTransaction\(|eth_sendTransaction|window\.ethereum\.request/);});
test('maintainer recipient unset and opt-in',()=>{assert.match(js,/MAINTAINER_UNITS = "0\.0055"/);assert.match(js,/MAINTAINER_ADDRESSES = Object\.freeze\(\{\}\)/);assert.match(html,/id="maintainer" type="checkbox"/);assert.doesNotMatch(html,/id="maintainer"[^>]*checked/);assert.match(js,/maintainerEl\.disabled=!ready/);});
test('all asset options are explicitly declared',()=>{for(const a of ['BTC','ETH','XMR','BNB','SOL','XRP','TRX','DOGE','USDC','USDT','DAI'])assert.match(js,new RegExp('id:"'+a+'"'));});
test('profile preview is text-only, never innerHTML',()=>{assert.doesNotMatch(js,/\.innerHTML\s*=/);assert.match(js,/textContent=safeName/);assert.match(js,/textContent=safeBio/);});
test('external resources are blocked by demo CSP',()=>{assert.match(html,/default-src 'none'/);assert.match(html,/connect-src 'none'/);});
test('JavaScript parses',()=>{new vm.Script(js);});

test('portable embed generator remains nontransactional and HTML escaped',()=>{assert.match(js,/const generateEmbed=/);assert.match(js,/escapeHtml\(profile.name\)/);assert.match(js,/escapeHtml\(address\)/);assert.doesNotMatch(js,/window\\.ethereum\\.request/);assert.match(html,/id="generate-embed"/);assert.match(html,/id="embed-output"/);assert.match(js,/no automatic wallet payment/);});
