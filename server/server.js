import express from 'express';
import session from 'express-session';
import pg from 'pg';
import {randomUUID} from 'node:crypto';
import {generateRegistrationOptions,verifyRegistrationResponse,generateAuthenticationOptions,verifyAuthenticationResponse} from '@simplewebauthn/server';
const app=express();
const origin=new URL(process.env.PUBLIC_ORIGIN || process.env.RENDER_EXTERNAL_URL).origin;
const rpID=new URL(origin).hostname;
if(!process.env.SESSION_SECRET || !process.env.DATABASE_URL) throw Error('SESSION_SECRET and DATABASE_URL are required');
const db=new pg.Pool({connectionString:process.env.DATABASE_URL});
await db.query('CREATE TABLE IF NOT EXISTS passkeys (id text PRIMARY KEY, owner text NOT NULL, public_key bytea NOT NULL, counter bigint NOT NULL, transports jsonb NOT NULL)');
app.set('trust proxy',1);
app.use(express.json({limit:'64kb'}));
app.use(session({secret:process.env.SESSION_SECRET,resave:false,saveUninitialized:false,cookie:{httpOnly:true,secure:true,sameSite:'strict',maxAge:3600000}}));
app.use((req,res,next)=>{res.set('Cache-Control','no-store');if(req.method==='POST' && req.get('origin')!==origin)return res.sendStatus(403);next()});
app.use(express.static('public'));
const rows=async owner=>(await db.query('SELECT * FROM passkeys WHERE owner=$1',[owner])).rows;
const challenge=(req,kind)=>{const c=req.session.challenge;delete req.session.challenge;if(!c||c.kind!==kind||Date.now()-c.time>120000)throw Error('Challenge expired');return c};
app.post('/api/register/options',async(req,res)=>{
 const owner=req.session.owner||randomUUID();
 const existing=await rows(owner);
 const options=await generateRegistrationOptions({rpName:'SKT Profile Demo',rpID,userID:Buffer.from(owner),userName:owner,attestationType:'none',excludeCredentials:existing.map(x=>({id:x.id,transports:x.transports})),authenticatorSelection:{residentKey:'required',userVerification:'required'}});
 req.session.challenge={kind:'register',value:options.challenge,owner,time:Date.now()};res.json(options);
});
app.post('/api/register/verify',async(req,res)=>{
 const c=challenge(req,'register');
 const result=await verifyRegistrationResponse({response:req.body,expectedChallenge:c.value,expectedOrigin:origin,expectedRPID:rpID,requireUserVerification:true});
 if(!result.verified)return res.sendStatus(400);
 const k=result.registrationInfo.credential;
 await db.query('INSERT INTO passkeys VALUES ($1,$2,$3,$4,$5)',[k.id,c.owner,Buffer.from(k.publicKey),k.counter,JSON.stringify(k.transports||[])]);
 await new Promise((resolve,reject)=>req.session.regenerate(e=>e?reject(e):resolve()));
 req.session.owner=c.owner;res.json({verified:true});
});
app.post('/api/login/options',async(req,res)=>{
 const options=await generateAuthenticationOptions({rpID,userVerification:'required'});
 req.session.challenge={kind:'login',value:options.challenge,time:Date.now()};res.json(options);
});
app.post('/api/login/verify',async(req,res)=>{
 const c=challenge(req,'login');
 const k=(await db.query('SELECT * FROM passkeys WHERE id=$1',[req.body.id])).rows[0];
 if(!k)return res.sendStatus(401);
 const result=await verifyAuthenticationResponse({response:req.body,expectedChallenge:c.value,expectedOrigin:origin,expectedRPID:rpID,requireUserVerification:true,credential:{id:k.id,publicKey:new Uint8Array(k.public_key),counter:Number(k.counter),transports:k.transports}});
 if(!result.verified)return res.sendStatus(401);
 const updated=await db.query('UPDATE passkeys SET counter=$1 WHERE id=$2 AND counter=$3',[result.authenticationInfo.newCounter,k.id,k.counter]);
 if(!updated.rowCount)return res.sendStatus(409);
 await new Promise((resolve,reject)=>req.session.regenerate(e=>e?reject(e):resolve()));
 req.session.owner=k.owner;res.json({verified:true});
});
app.get('/api/private',async(req,res)=>{
 if(!req.session.owner)return res.sendStatus(401);
 res.json({message:'가상 비공개 정보: 프로젝트 코드 DEMO-2026, 관심 분야 보안 실습',passkeys:(await rows(req.session.owner)).map(k=>({id:k.id}))});
});
app.post('/api/delete',async(req,res)=>{
 if(!req.session.owner)return res.sendStatus(401);
 const client=await db.connect();
 try{await client.query('BEGIN');await client.query('SELECT pg_advisory_xact_lock(hashtext($1))',[req.session.owner]);const r=await client.query('DELETE FROM passkeys WHERE owner=$1 AND id=$2 AND (SELECT count(*) FROM passkeys WHERE owner=$1)>1',[req.session.owner,req.body.id]);await client.query('COMMIT');res.json({deleted:r.rowCount===1});}catch(e){await client.query('ROLLBACK');throw e}finally{client.release()}
});
app.post('/api/logout',(req,res)=>req.session.destroy(()=>res.clearCookie('connect.sid').json({ok:true})));
app.use((err,req,res,next)=>{console.error(err.message);res.status(400).json({error:'Request failed or verification rejected'});});
app.listen(process.env.PORT||3000,'0.0.0.0');
