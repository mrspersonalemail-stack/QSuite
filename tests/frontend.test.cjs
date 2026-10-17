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
