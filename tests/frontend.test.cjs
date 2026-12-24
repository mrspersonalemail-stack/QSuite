const {test}=require('node:test');
const assert=require('node:assert/strict');
const fs=require('node:fs');
const vm=require('node:vm');
const context={URLSearchParams};vm.createContext(context);
vm.runInContext(fs.readFileSync('backend/qsuite/web/ui.js','utf8'),context);
const ui=context.QSuiteUI;
test('helper navigation contains no security/system pages',()=>{
  const pages=Array.from(ui.allowed(['minecraft.view','crafty.view','member_news.view','packages.view']),x=>x[0]);
  assert.deepEqual(pages,['dashboard','minecraft','crafty','membernews','packages','settings']);
});
test('log viewer gets only assigned log navigation',()=>{
  assert.deepEqual(Array.from(ui.allowed(['logs.minecraft.read']),x=>x[0]),['dashboard','logs','settings']);
});
test('required account setup prevents navigation into assigned admin tools',()=>{
  assert.deepEqual(Array.from(ui.allowed(['security.view','system.view'],true),x=>x[0]),['settings']);
});
test('custom roles use permission membership, not role names',()=>{
  assert.deepEqual(Array.from(ui.allowed(['member_news.view']),x=>x[0]),['dashboard','membernews','settings']);
});
test('legacy login navigation remains local and known',()=>{
  assert.equal(ui.page('/login','?next=%2Fpanel%2Fdashboard'),'dashboard');
  assert.equal(ui.page('/login','?next=https%3A%2F%2Fevil.example%2Fpanel%2Fsecurity'),'dashboard');
  assert.equal(ui.page('/panel/users'),'users');
  assert.equal(ui.page('/panel/unknown'),'dashboard');
});
test('reduced motion removes all animation and transition and mobile keeps safe dialogs',()=>{
  const css=fs.readFileSync('backend/qsuite/web/style.css','utf8');
  assert.match(css,/@media\(prefers-reduced-motion:reduce\).*animation:none!important;transition:none!important/s);
  assert.match(css,/max-height:calc\(100dvh - 36px\)/);
  assert.match(css,/\.table-wrap\{[^}]*overflow:auto/);
});

function enrollmentFixture(overrides={}) {
  const source=fs.readFileSync('backend/qsuite/web/app.js','utf8');
  const start=source.indexOf('function totpEnrollment('), end=source.indexOf('\nasync function fresh(',start);
  assert.ok(start>=0&&end>start);
  const node=(tag,text)=>({tag,text,children:[],append(...items){this.children.push(...items);},
    replaceChildren(...items){this.children=items;},focus(){}});
  const requests=[];
  const sandbox={el:node,card:title=>node('article',title),button:(text,click)=>Object.assign(node('button',text),{click}),
    actor:{mfa:false},fresh:async()=>{},notice:()=>{},showShell:async()=>{},
    api:async(path,method,body)=>{requests.push({path,method,body});
      if(path==='auth/totp/enroll')return {uri:'private-fixture-uri'};
      if(path==='auth/totp/confirm')return {recovery_codes:['private-fixture-recovery']};
      return {mfa:true};},...overrides};
  vm.createContext(sandbox);vm.runInContext(source.slice(start,end),sandbox);
  const root=node('root');sandbox.totpEnrollment(root);
  return {root,requests,enroll:root.children[0],sandbox};
}

test('TOTP setup has one in-flight enrollment and keeps leading zeroes on confirmation',async()=>{
  let release,reauth=0;
  const gate=new Promise(resolve=>{release=resolve;});
  const {root,requests,enroll}=enrollmentFixture({fresh:()=>{reauth++;return gate;}});
  const first=enroll.click();await enroll.click();
  assert.equal(reauth,1);assert.equal(enroll.disabled,true);
  release();await first;await enroll.click();
  assert.equal(root.children.length,2);
  assert.equal(requests.filter(r=>r.path==='auth/totp/enroll').length,1);
  const card=root.children[1],form=card.children.find(n=>n.tag==='form');
  const input=form.children[0].children[0],confirm=form.children[1];
  assert.equal(input.type,'text');assert.equal(input.inputMode,'numeric');
  assert.equal(input.minLength,6);assert.equal(input.maxLength,6);
  input.value='005924';
  const event={preventDefault(){}};
  const confirming=form.onsubmit(event);await form.onsubmit(event);await confirming;
  assert.equal(confirm.disabled,false);
  const confirmations=requests.filter(r=>r.path==='auth/totp/confirm');
  assert.equal(confirmations.length,1);assert.equal(confirmations[0].body.otp,'005924');
  assert.equal(input.value,'');
  assert.ok(card.children.some(n=>n.text?.includes('wait for the next authenticator code')));
});

test('TOTP setup cancellation permits a retry',async()=>{
  const {enroll,root,requests}=enrollmentFixture({fresh:async()=>{throw new Error('Operation cancelled');}});
  await assert.rejects(enroll.click(),/Operation cancelled/);
  assert.equal(enroll.disabled,false);assert.equal(root.children.length,1);assert.equal(requests.length,0);
});

// Runs the real terminal page and returns what typing or pasting puts on the socket.
async function terminalFixture() {
  const source=fs.readFileSync('backend/qsuite/web/app.js','utf8');
  const page=source.slice(source.indexOf('\n terminal:async()=>')+1,source.indexOf('\n settings:'));
  const helpers=source.slice(source.indexOf('\n// The server rejects frames')+1,source.indexOf('\nfunction closeTerminal('));
  const sent=[];let type,open;
  class Socket{static OPEN=1;constructor(){this.readyState=1;}send(frame){sent.push(frame);}}
  const node=()=>({append(){}});
  const sandbox={TextEncoder,WebSocket:Socket,location:{protocol:'https:',host:'qsuite.test'},
    window:{Terminal:class{open(){}focus(){}onData(handler){type=handler;}}},
    api:async path=>path==='settings'?{terminal_enabled:true}:{ticket:'ticket'},fresh:async()=>{},closeTerminal:()=>{},
    card:node,el:node,button:(text,click)=>{open=click;return node();}};
  vm.createContext(sandbox);
  vm.runInContext('var terminalSocket=null,terminalView=null;\n'+helpers+'\nvar pages={'+page+'};',sandbox);
  await sandbox.pages.terminal();await open();
  vm.runInContext('terminalSocket.onopen()',sandbox);
  return {sent,type:data=>{sent.length=0;type(data);return sent;}};
}

test('terminal splits a large paste into frames the server accepts',async()=>{
  const {type}=await terminalFixture();
  const size=frame=>Buffer.byteLength(frame);
  assert.deepEqual(Array.from(type('a'.repeat(4096)),size),[4096]);
  assert.deepEqual(Array.from(type('a'.repeat(4097)),size),[4096,1]);
  // Two, three and four byte characters that straddle the limit move whole to the next frame.
  for(const [char,bytes] of [['\u00e9',2],['\u20ac',3],['\u{1f600}',4]]){
    const text='a'.repeat(4097-bytes)+char+char.repeat(3000)+'end';
    const frames=Array.from(type(text),frame=>Buffer.from(frame));
    assert.ok(frames.every(frame=>frame.length<=4096));
    assert.equal(frames[0].length,4097-bytes);
    assert.equal(frames.map(frame=>new TextDecoder('utf-8',{fatal:true}).decode(frame)).join(''),text);
  }
  assert.deepEqual(Array.from(type('a'.repeat(4092)+'\u{1f600}'),size),[4096]);
});

test('terminal sends the ticket as text and all input as binary frames',async()=>{
  const {sent,type}=await terminalFixture();
  assert.deepEqual(sent,['ticket']);
  const frames=type('{"resize":[1,1]}');
  assert.equal(frames.length,1);assert.ok(ArrayBuffer.isView(frames[0]));
  assert.equal(Buffer.from(frames[0]).toString(),'{"resize":[1,1]}');
});
