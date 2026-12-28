import {spawn} from 'node:child_process'
import {randomBytes} from 'node:crypto'
import {createConnection} from 'node:net'
import {setTimeout as pause} from 'node:timers/promises'
const open=port=>new Promise(resolve=>{
 const c=createConnection(port,'127.0.0.1')
 c.once('connect',()=>{c.destroy();resolve(true)})
 c.once('error',()=>resolve(false))
})
if(await open(7000)||await open(6379))throw Error('Triad or Redis port already in use')
const key=randomBytes(32).toString('hex')
const redis=spawn('redis-server',['-'],{windowsHide:true,stdio:['pipe','ignore','inherit']})
redis.stdin.end(['bind 127.0.0.1','port 6379','save ""','appendonly no','requirepass '+key].join('\n')+'\n')
process.on('exit',()=>redis.kill())
for(let n=0;!await open(6379);n++){if(n>100||redis.exitCode!==null)throw Error('Redis unavailable');await pause(100)}
const app=spawn(process.execPath,['--import','tsx','server.ts'],{windowsHide:true,env:{...process.env,REDIS_URL:'redis://:'+key+'@127.0.0.1:6379',PORT:'7000'},stdio:'inherit'})
app.once('exit',code=>process.exit(code??1))
redis.once('exit',()=>app.kill())
