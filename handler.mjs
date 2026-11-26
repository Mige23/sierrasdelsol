import {createHash,randomBytes,timingSafeEqual} from 'node:crypto';
import {clean,day,error} from './validation.mjs';
import {login,admin} from './pages.mjs';
const hash=s=>createHash('sha256').update(s).digest('hex');
const equal=(a,b)=>timingSafeEqual(Buffer.from(hash(a),'hex'),Buffer.from(hash(b),'hex'));
const cookieName='sierras_session';
const headers={'Cache-Control':'no-store','X-Content-Type-Options':'nosniff','X-Frame-Options':'DENY','Referrer-Policy':'same-origin','X-Robots-Tag':'noindex, nofollow','Content-Security-Policy':"default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' https://images.unsplash.com data:; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'; object-src 'none'"};
const respond=(body,status=200,extra={})=>new Response(body,{status,headers:{...headers,...extra}});
const json=(data,status=200)=>respond(JSON.stringify(data),status,{'Content-Type':'application/json; charset=utf-8'});
const html=(data,status=200)=>respond(data,status,{'Content-Type':'text/html; charset=utf-8'});
const redirect=(cookie)=>respond(null,303,{Location:'/admin',...(cookie?{'Set-Cookie':cookie}:{})});
const cookie=(value,age)=>`${cookieName}=${value}; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=${age}`;
const token=req=>(req.headers.get('cookie')||'').split(';').map(s=>s.trim()).find(s=>s.startsWith(cookieName+'='))?.slice(cookieName.length+1)||'';
const loginError=(msg,status)=>html(login.replace('<!--LOGIN_ERROR-->',`<div class="notice error" role="alert">${msg}</div>`),status);
async function payload(req,form=false){const type=req.headers.get('content-type')||'';if(!type.startsWith(form?'application/x-www-form-urlencoded':'application/json'))error('Formato no admitido.',415);let raw=await req.text();if(Buffer.byteLength(raw)>16000)error('Solicitud demasiado grande.',413);if(form)return Object.fromEntries(new URLSearchParams(raw));try{let obj=JSON.parse(raw);if(!obj||typeof obj!=='object'||Array.isArray(obj))throw Error();return obj;}catch{error('Datos inválidos.');}}
export function createHandler(getDb,env=process.env){return async function handler(req,context={}){try{
 const url=new URL(req.url),p=url.pathname.replace(/\/$/,'')||'/',m=req.method;
 if(m!=='GET'&&(req.headers.get('sec-fetch-site')==='cross-site'||(req.headers.get('origin')&&req.headers.get('origin')!==url.origin)))return json({error:'Origen no permitido.'},403);
 const user=env.ADMIN_USER||'admin',pw=env.ADMIN_PASSWORD||'';
 const configured=pw.length>=14&&pw!=='Sierras2026!';
 if(p==='/admin'&&m==='GET'&&!configured)return loginError('El administrador debe configurar ADMIN_PASSWORD en Netlify.',503);
 if(p==='/admin/login'&&m==='POST'&&!configured)return loginError('Acceso aún no configurado.',503);
 const db=getDb();const credentials=hash(user+'\0'+pw),t=token(req);
 async function auth(){if(!configured||!/^\w{64}$/.test(t))return false;const rows=await db.sql`SELECT 1 FROM sierras_sessions WHERE token_hash=${hash(t)} AND expires_at>now() AND credential_hash=${credentials}`;return rows.length>0;}
 async function limit(kind,max,seconds){const k=kind+':'+hash(context.ip||'unknown');const r=await db.sql`INSERT INTO sierras_limits(key,count,expires_at) VALUES(${k},1,now()+(${seconds}::int*interval '1 second')) ON CONFLICT(key) DO UPDATE SET count=CASE WHEN sierras_limits.expires_at<=now() THEN 1 ELSE LEAST(sierras_limits.count+1,1000000) END, expires_at=CASE WHEN sierras_limits.expires_at<=now() THEN EXCLUDED.expires_at ELSE sierras_limits.expires_at END RETURNING count`;return {allowed:r[0].count<=max,key:k};}
 async function load(){const r=await db.sql`SELECT records FROM sierras_state WHERE id=1`;if(!r.length)throw Error('Missing state');return r[0].records;}
 async function mutate(input,id,priv){const c=await db.pool.connect();try{await c.query('BEGIN');const r=await c.query('SELECT records FROM sierras_state WHERE id=1 FOR UPDATE');const records=r.rows[0].records;let i=id?records.findIndex(x=>x.id===id):-1;if(id&&i<0)error('Reserva no encontrada.',404);const rec=clean(input,records,id?records[i]:null,priv);if(id)records[i]=rec;else records.push(rec);await c.query('UPDATE sierras_state SET records=$1::jsonb WHERE id=1',[JSON.stringify(records)]);await c.query('COMMIT');return rec;}catch(e){await c.query('ROLLBACK');throw e;}finally{c.release();}}
 if(m==='GET'&&p==='/admin'){if(url.pathname.endsWith('/'))return redirect();return html(await auth()?admin:login);}
 if(m==='POST'&&p==='/admin/login'){const a=await limit('login',5,900);if(!a.allowed)return loginError('Demasiados intentos. Volvé a intentar en 15 minutos.',429);const data=await payload(req,true);if(typeof data.password!=='string'||data.password.length>256||!equal(data.password,pw)||!equal(data.username||'',user))return loginError('Usuario o contraseña incorrectos.',401);await db.sql`DELETE FROM sierras_limits WHERE key=${a.key}`;await db.sql`DELETE FROM sierras_sessions WHERE expires_at<=now() OR token_hash=${hash(t)}`;await db.sql`DELETE FROM sierras_limits WHERE expires_at<=now()`;const next=randomBytes(32).toString('hex');await db.sql`INSERT INTO sierras_sessions(token_hash,expires_at,credential_hash) VALUES(${hash(next)},now()+interval '8 hours',${credentials})`;return redirect(cookie(next,28800));}
 if(m==='POST'&&p==='/admin/logout'){if(t)await db.sql`DELETE FROM sierras_sessions WHERE token_hash=${hash(t)}`;return redirect(cookie('',0));}
 if(m==='GET'&&p==='/api/availability')return json((await load()).filter(r=>r.status!=='cancelled'&&r.out>day()).map(({room,in:a,out:b})=>({room,in:a,out:b})));
 if(m==='POST'&&p==='/api/reservations'){if(!(await limit('reserve',15,3600)).allowed)return json({error:'Demasiadas solicitudes. Intentá más tarde.'},429);const rec=await mutate(await payload(req),null,false);return json({id:rec.id},201);}
 if(p.startsWith('/api/admin/')){if(!await auth())return json({error:'Iniciá sesión.'},401);
 if(m==='GET'&&p==='/api/admin/reservations')return json(await load());
 if(m==='POST'&&p==='/api/admin/reservations')return json(await mutate(await payload(req),null,true),201);
 if(m==='PATCH'&&/^\/api\/admin\/reservations\/R-\d+$/.test(p))return json(await mutate(await payload(req),p.split('/').pop(),true));}
 return json({error:'No encontrado.'},404);
 }catch(e){if(!e.status)console.error('Sierras request failed:',e.code||e.name);return json({error:e.status?e.message:'Error interno del servidor.'},e.status||500);}};}
