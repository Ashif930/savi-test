// Disposable integration fixture. Only run inside an isolated test network.
const http = require('node:http')
const { randomBytes, scryptSync, timingSafeEqual, createHash } = require('node:crypto')
const db = new (require('pg').Pool)()
const query = async (sql, params) => (await db.query(sql, params)).rows[0]
const digest = token => createHash('sha256').update(token).digest('hex')
const random = () => randomBytes(32).toString('hex')
const derive = (password, salt) => scryptSync(password, salt, 64, {N:131072,r:8,p:1,maxmem:256*1024*1024})

async function start() {
  await db.query(`
    CREATE TABLE IF NOT EXISTS users (name text PRIMARY KEY, salt text, hash bytea);
    CREATE TABLE IF NOT EXISTS sessions (id text PRIMARY KEY, owner text REFERENCES users, expires timestamptz);
    CREATE TABLE IF NOT EXISTS receipts (owner text REFERENCES users, cents integer CHECK(cents>0));
  `)
  const salt = random()
  const password = process.env.FIXTURE_PASSWORD
  if (!password) throw Error('Missing ephemeral password')
  await query('INSERT INTO users VALUES ($1,$2,$3) ON CONFLICT DO NOTHING',
              ['demo',salt,derive(password,salt)])
  http.createServer(async (req,res) => {
    const send = (status,data={}) => {
      res.writeHead(status, {'Content-Type':'application/json','Cache-Control':'no-store'})
      res.end(JSON.stringify(data))
    }
    try {
      const route = req.method+' '+req.url
      if (route==='GET /health') {
        await query('SELECT 1')
        return send(200,{version:process.env.RELEASE})
      }
      let raw=''
      for await (const chunk of req) {
        raw+=chunk
        if (raw.length>2048) return send(413)
      }
      const body=JSON.parse(raw||'{}')
      if (route==='POST /login') {
        const user=await query('SELECT * FROM users WHERE name=$1',[body.name])
        if (!user || !timingSafeEqual(user.hash,derive(body.password,user.salt))) return send(401)
        const token=random()
        await query("INSERT INTO sessions VALUES ($1,$2,now()+interval '5 minutes')",[digest(token),user.name])
        res.setHeader('Set-Cookie','sid='+token+'; HttpOnly; Secure; SameSite=Strict; Path=/')
        return send(200)
      }
      const id=digest((req.headers.cookie||'').match(/(?:^|; *)sid=([a-f0-9]{64})(?:;|$)/)?.[1]||'')
      const session=await query('SELECT owner FROM sessions WHERE id=$1 AND expires>now()',[id])
      if (!session) return send(401)
      if (route==='POST /logout') {
        await query('DELETE FROM sessions WHERE id=$1',[id])
        return send(200)
      }
      if (route==='POST /receipts') {
        if (!Number.isSafeInteger(body.cents)||body.cents<1||body.cents>2147483647) return send(400)
        await query('INSERT INTO receipts VALUES ($1,$2)',[session.owner,body.cents])
        return send(201)
      }
      if (route==='GET /receipts') return send(200,await query('SELECT COALESCE(SUM(cents),0) AS cents FROM receipts WHERE owner=$1',[session.owner]))
      send(404)
    } catch(e) { send(e instanceof SyntaxError?400:500) }
  }).listen(8080,'127.0.0.1')
}
start()
