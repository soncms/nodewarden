import assert from 'node:assert/strict';
import test from 'node:test';
import { unzipSync, strFromU8 } from 'fflate';
import { ZipReader, Uint8ArrayReader, Uint8ArrayWriter } from '@zip.js/zip.js';
import { IMPORT_SOURCES, getFileAcceptBySource } from '../webapp/src/lib/import-format-sources';
import { parseImportPayloadBySource } from '../webapp/src/lib/import-formats';
import { normalizeBitwardenImport } from '../webapp/src/lib/import-formats-bitwarden';
import { EXPORT_FORMATS, buildPlainBitwardenJsonDocument, buildBitwardenCsvString, buildAccountEncryptedBitwardenJsonString, buildPasswordProtectedBitwardenJsonString, buildBitwardenZipBytes, encryptZipBytesWithPassword, buildNodeWardenAttachmentRecords, buildNodeWardenPlainJsonDocument, attachNodeWardenEncryptedAttachmentPayload, buildExportFileName } from '../webapp/src/lib/export-formats';
import { base64ToBytes, bytesToBase64, encryptBw, decryptBw, hkdfExpand, pbkdf2 } from '../webapp/src/lib/crypto';
import { convertToNoteIfNeeded } from '../webapp/src/lib/import-format-shared';
import type { Cipher } from '../webapp/src/lib/types';
const pw = '  synthetic, "secret" \t ';
const user = ' demo user ';
const csv = (...rows: string[][]) => rows.map(r=>r.map(v=>`"${v.replaceAll('"','""')}"`).join(',')).join('\r\n');
const loginFrom = (source: Parameters<typeof parseImportPayloadBySource>[0], input: string) => parseImportPayloadBySource(source,input).ciphers[0]?.login as {username:string,password:string};
for (const source of ['chrome','edge','brave','opera','vivaldi','firefox_csv','arc_csv'] as const) {
  test(`${source} preserves opaque login credentials`, () => {
    const login=loginFrom(source,csv(['name','url','username','password'],['Demo','https://example.test',user,pw]));
    assert.equal(login?.username,user); assert.equal(login?.password,pw);
  });
}
test('Safari, Bitwarden, KeePass CSV and Passky JSON keep spaces',()=>{
  for (const [source, input] of [
    ['safari_csv',csv(['Title','URL','Username','Password'],['Demo','https://example.test',user,pw])],
    ['bitwarden_csv',csv(['type','name','login_username','login_password'],['login','Demo',user,pw])],
    ['keepass_csv',csv(['Account','Login Name','Password','Web Site'],['Demo',user,pw,'https://example.test'])],
    ['passky_json',JSON.stringify({passwords:[{website:'example.test',username:user,password:pw}]})],
  ] as const) {
    const login=loginFrom(source,input); assert.equal(login?.password,pw,source); assert.equal(login?.username,user,source);
  }
});
test('Dashlane keeps a passwordless login with notes and an OTP secret', () => {
  const [cipher] = parseImportPayloadBySource('dashlane_csv', csv(
    ['username', 'title', 'url', 'note', 'otpSecret'],
    [user, 'Demo', 'https://example.test', 'fixture', 'JBSWY3DPEHPK3PXP'],
  )).ciphers;
  assert.equal(cipher.type, 1);
  assert.equal(cipher.notes, 'fixture');
  assert.deepEqual(cipher.login, {
    username: user, password: null, totp: 'JBSWY3DPEHPK3PXP',
    uris: [{ uri: 'https://example.test', match: null }],
  });
});
const manyCsv = [
  ['avira_csv',['name','website','username','password'],['Demo','example.test',user,pw]],
  ['avast_csv',['name','web','login','password'],['Demo','example.test',user,pw]],
  ['blur_csv',['label','domain','username','password'],['Demo','example.test',user,pw]],
  ['buttercup_csv',['title','url','username','password'],['Demo','example.test',user,pw]],
  ['lastpass',['name','url','username','password'],['Demo','example.test',user,pw]],
  ['dashlane_csv',['title','url','username','password'],['Demo','example.test',user,pw]],
  ['codebook_csv',['Title','URL','Username','Password'],['Demo','example.test',user,pw]],
  ['keepassx_csv',['Title','URL','Username','Password'],['Demo','example.test',user,pw]],
  ['myki_csv',['nickname','url','username','password'],['Demo','example.test',user,pw]],
  ['netwrix_csv',['Name','URL','Benutzername','Passwort'],['Demo','example.test',user,pw]],
  ['roboform_csv',['Name','Url','Login','Pwd'],['Demo','example.test',user,pw]],
  ['nordpass_csv',['type','name','url','username','password'],['password','Demo','example.test',user,pw]],
  ['meldium_csv',['Name','URL','UserName','Password'],['Demo','example.test',user,pw]],
  ['onepassword_mac_csv',['title','type','url','username','password'],['Demo','login','example.test',user,pw]],
  ['onepassword_win_csv',['title','url','username','password'],['Demo','example.test',user,pw]],
] as const;
for (const [source,headers,values] of manyCsv) test(`${source} credential fixture`,()=>{
  const login=loginFrom(source,csv([...headers],[...values])); assert.equal(login?.password,pw,source);assert.equal(login?.username,user,source);
});
for(const [source,input] of [
 ['avast_json',{logins:[{custName:'Demo',url:'example.test',loginName:user,pwd:pw}]}],
 ['keeper_json',{records:[{title:'Demo',login:user,password:pw,login_url:'example.test'}]}],
 ['enpass_json',{items:[{title:'Demo',template_type:'login.basic',fields:[{type:'username',value:user},{type:'password',value:pw}]}]}],
 ['onepassword_1pif',{title:'Demo',typeName:'webforms.WebForm',location:'example.test',details:{fields:[{designation:'username',value:user},{designation:'password',value:pw}]}}],
] as const) test(`${source} credential fixture`,()=>{const login=loginFrom(source,JSON.stringify(input));assert.equal(login?.password,pw,source);assert.equal(login?.username,user,source);});
for(const [source,input] of [
 ['ascendo_csv',csv(['Demo','username',user,'password',pw,'note'])],
 ['blackberry_csv',csv(['name','url','username','password'],['Demo','example.test',user,pw])],
 ['encryptr_csv',csv(['Label','Entry Type','Username','Password','Site URL'],['Demo','Password',user,pw,'example.test'])],
 ['enpass_csv',csv(['Demo','username',user,'password',pw,'note'])],
 ['keeper_csv',csv(['Folder','Demo',user,pw,'example.test','note'])],
 ['logmeonce_csv',csv(['Demo','example.test',user,pw])],
 ['zohovault_csv',csv(['Password Name','Password URL','SecretData'],['Demo','example.test',`Username: ${user}\nPassword: ${pw}`])],
 ['msecure_csv',csv(['Demo','Login','Unassigned','note','example.test',user,pw])],
 ['dashlane_json',JSON.stringify({AUTHENTIFIANT:[{title:'Demo',login:user,password:pw,domain:'example.test'}]})],
 ['passman_json',JSON.stringify([{label:'Demo',username:user,password:pw,url:'example.test'}])],
 ['psono_json',JSON.stringify({items:[{type:'website_password',website_password_title:'Demo',website_password_username:user,website_password_password:pw,website_password_url:'example.test'}]})],
 ['passwordboss_json',JSON.stringify({items:[{name:'Demo',identifiers:{username:user,password:pw}}]})],
 ['protonpass_json',JSON.stringify({vaults:{one:{name:'Demo',items:[{data:{type:'login',metadata:{name:'Demo'},content:{itemUsername:user,password:pw,urls:['example.test']}}}]}}})],
 ['onepassword_1pux',JSON.stringify({accounts:[{vaults:[{attrs:{name:'Demo'},items:[{categoryUuid:'001',overview:{title:'Demo'},details:{loginFields:[{designation:'username',value:user},{designation:'password',value:pw}]}}]}]}]})],
] as const) test(`${source} credential fixture`,()=>{const login=loginFrom(source,input);assert.equal(login?.password,pw,source);assert.equal(login?.username,user,source);});
test('a whitespace-only password is not converted to a secure note',()=>{
 const cipher={type:1,login:{username:null,password:' ',uris:null}}; convertToNoteIfNeeded(cipher); assert.equal(cipher.type,1); assert.equal(cipher.login.password,' ');
});
test('all advertised import source identifiers are unique and have accept filters',()=>{
 assert.equal(new Set(IMPORT_SOURCES.map(s=>s.id)).size,IMPORT_SOURCES.length);
 for(const source of IMPORT_SOURCES) assert.ok(getFileAcceptBySource(source.id),source.id);
});
test('all seven advertised export formats: encrypted/plain JSON, CSV, ZIP attachments and NodeWarden payloads round-trip synthetic contents',async()=>{
 const e=new Uint8Array(32).fill(13),m=new Uint8Array(32).fill(17),enc=async(s:string)=>encryptBw(new TextEncoder().encode(s),e,m);
 const cipher:Cipher={id:'00000000-0000-4000-8000-000000000001',type:1,name:await enc('Example'),login:{username:await enc(user),password:await enc(pw),uris:[{uri:await enc('https://example.test')}]}};
 const params={folders:[],ciphers:[cipher],userEncB64:bytesToBase64(e),userMacB64:bytesToBase64(m)};
 const document=await buildPlainBitwardenJsonDocument(params); assert.equal((document.items as any[])[0].login.password,pw);
 assert.equal((normalizeBitwardenImport(document).ciphers[0].login as any).password,pw);
 const exportedCsv=buildBitwardenCsvString(document); assert.equal(loginFrom('bitwarden_csv',exportedCsv).password,pw);
 const account=await buildAccountEncryptedBitwardenJsonString(params); const accountDoc=JSON.parse(account); assert.equal(new TextDecoder().decode(await decryptBw(accountDoc.items[0].login.password,e,m)),pw);
 const passwordJson=JSON.parse(await buildPasswordProtectedBitwardenJsonString({plaintextJson:JSON.stringify(document),password:'synthetic export',kdf:{kdfType:0,kdfIterations:10}}));
 const keyMaterial=await pbkdf2('synthetic export',new TextEncoder().encode(passwordJson.salt),10,32);
 const ek=await hkdfExpand(keyMaterial,'enc',32),mk=await hkdfExpand(keyMaterial,'mac',32);
 assert.deepEqual(JSON.parse(new TextDecoder().decode(await decryptBw(passwordJson.data,ek,mk))),document);
 const bytes=new Uint8Array([0,1,250,255]),attachments=[{cipherId:cipher.id,fileName:'sample.bin',bytes}];
 for(const content of [JSON.stringify(document),account]) {const zip=unzipSync(buildBitwardenZipBytes(content,attachments));assert.equal(strFromU8(zip['data.json']),content);assert.deepEqual(zip[`attachments/${cipher.id}/sample.bin`],bytes);}
 const zip=await encryptZipBytesWithPassword(buildBitwardenZipBytes(JSON.stringify(document),attachments),'zip synthetic');
 assert.equal(zip.encrypted,true); const zr=new ZipReader(new Uint8ArrayReader(zip.bytes),{password:'zip synthetic',useWebWorkers:false});
 try { const entries=await zr.getEntries(); const file=entries.find(x=>x.filename.endsWith('sample.bin')); assert.ok(file&&!file.directory); assert.deepEqual(await file.getData(new Uint8ArrayWriter()),bytes); } finally {await zr.close();}
 const records=buildNodeWardenAttachmentRecords(attachments,new Map([[cipher.id,0]])); assert.deepEqual(base64ToBytes(records[0].data),bytes);
 const plain=buildNodeWardenPlainJsonDocument(document,records);assert.deepEqual(plain.nodewardenAttachments,records);
 const encrypted=JSON.parse(await attachNodeWardenEncryptedAttachmentPayload(account,records,params.userEncB64,params.userMacB64));
 assert.deepEqual(JSON.parse(new TextDecoder().decode(await decryptBw(encrypted.nodewardenAttachmentsEnc,e,m))).nodewardenAttachments,records);
 assert.equal(EXPORT_FORMATS.length,7); for(const f of EXPORT_FORMATS)assert.ok(buildExportFileName(f.id).includes('export'));
});
