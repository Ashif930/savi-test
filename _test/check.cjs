const assert = require('node:assert/strict')
const {spawn} = require('node:child_process')
const {once} = require('node:events')
const {setTimeout:pause} = require('node:timers/promises')
const base='http://127.0.0.1:8080'
let server
async function stop(){
  if (!server || server.exitCode!==null || server.signalCode) return
  const done=once(server,'exit')
  server.kill()
  await done
}
async function deploy(version){
  await stop()
  server=spawn(process.execPath,['./'+version+'/server.cjs'],{
    env:{...process.env,RELEASE:version},stdio:'inherit'
  })
  for(let i=0;i<100;i++){
    if(server.exitCode!==null) throw Error('Server failed')
    const r=await fetch(base+'/health').catch(()=>null)
    if(r?.ok && (await r.json()).version===version){
      console.log('PASS server + PostgreSQL health',version)
      return
    }
    await pause(150)
  }
  throw Error('Server unavailable')
}
async function call(status,path,body,cookie=''){
  const r=await fetch(base+path,{method:body?'POST':'GET',headers:{cookie,'Content-Type':'application/json'},body:JSON.stringify(body)})
  assert.equal(r.status,status,path)
  return r
}
async function test(){
  await deploy('v1')
  await call(401,'/receipts')
  await call(401,'/login',{name:'demo',password:'wrong'})
  const login=await call(200,'/login',{name:'demo',password:process.env.FIXTURE_PASSWORD})
  const header=login.headers.get('set-cookie')
  assert.match(header,/HttpOnly; Secure; SameSite=Strict/)
  const cookie=header.split(';')[0] // test client manually passes cookie over loopback only
  console.log('PASS anonymous denial, wrong password, login and cookie attributes')
  await call(400,'/receipts',{cents:-1},cookie)
  await call(201,'/receipts',{cents:12345},cookie)
  for(const [i,v] of ['v1','v2','v1'].entries()){
    if(i) await deploy(v)
    assert.equal((await (await call(200,'/receipts',undefined,cookie)).json()).cents,'12345')
    console.log('PASS stored amount and session',v)
  }
  await call(200,'/logout',{},cookie)
  await call(401,'/receipts',undefined,cookie)
  console.log('PASS logout revokes session')
}
test().finally(stop)
