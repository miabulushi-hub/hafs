// Node.js on Vercel. Only the server knows the Apps Script URL and signing key.
const {createHmac,randomUUID}=require('node:crypto');
const methods=new Map(Object.entries({
  apiVersion:0,apiPublic:0,apiMedia:0,apiSearch:3,apiLogin:1,apiLogout:1,apiAdmin:1,apiWrite:2
}));
function valid(fn,a){
  if(!methods.has(fn)||!Array.isArray(a)||a.length!==methods.get(fn)) return false;
  if(fn==='apiLogin') return typeof a[0]==='string' && a[0].length<=100;
  if(fn==='apiSearch') return a.every(x=>typeof x==='string' && x.length<=250) &&
    /^\d{4}-\d{2}-\d{2}$/.test(a[0]) && a[2].length<=100;
  if(['apiAdmin','apiWrite','apiLogout'].includes(fn)){
    if(typeof a[0]!=='string'|| !/^[0-9a-f-]{72}$/i.test(a[0])) return false;
    if(fn==='apiWrite') return Array.isArray(a[1]) && a[1].length<=400 &&
      a[1].every(c=>Array.isArray(c)&&c.length===3&&typeof c[0]==='string'&&
        (c[1]===null||typeof c[1]==='string')&&Number.isSafeInteger(c[2])&&c[2]>=0);
  }
  return true;
}
module.exports=async function handler(req,res){
  res.setHeader('Cache-Control','private, no-store, max-age=0');
  res.setHeader('X-Content-Type-Options','nosniff');
  const error=(s,e)=>res.status(s).json({error:e});
  if(req.method!=='POST')return error(405,'METHOD');
  if(!/^application\/json(?:;|$)/i.test(req.headers['content-type']||''))return error(415,'FORMAT');
  if(req.headers['sec-fetch-site']==='cross-site')return error(403,'ORIGIN');
  const url=(process.env.GAS_URL||'').trim(),secret=(process.env.BRIDGE_SECRET||'').trim();
  if(!/^https:\/\/script\.google\.com\/macros\/s\/[\w-]+\/exec$/.test(url)||secret.length<32)return error(503,'CONFIG');
  let request;
  try {request=typeof req.body==='string'?JSON.parse(req.body):req.body;}catch{return error(400,'FORMAT')}
  const {fn,args}=request||{};
  if(!valid(fn,args))return error(400,'FORMAT');
  const mac=data=>createHmac('sha256',secret).update(data);
  const ip=String(req.headers['x-vercel-forwarded-for']||req.headers['x-forwarded-for']||req.socket?.remoteAddress||'unknown').split(',')[0].trim();
  const client=mac('client:'+ip).digest('hex').slice(0,32);
  const data=JSON.stringify({fn,args,ts:Date.now(),nonce:randomUUID(),client});
  try {
    const reply=await fetch(url,{method:'POST',headers:{'Content-Type':'application/json'},
      body:JSON.stringify({data,mac:mac(data).digest('base64')}),redirect:'follow',signal:AbortSignal.timeout(50000)});
    if(!reply.ok)return error(502,'GOOGLE');
    const raw=await reply.text();
    if(Buffer.byteLength(raw)>4400000)return error(413,'SIZE');
    let result;
    try{result=JSON.parse(raw)}catch{return error(502,'GOOGLE')}
    if(result.error){
      const codes={AUTH:401,BRIDGE:502,SHEETS:502,LIMIT:429,METHOD:400};
      return Object.hasOwn(codes,result.error)?error(codes[result.error],result.error):error(502,'GOOGLE');
    }
    if(!Object.hasOwn(result,'result'))return error(502,'GOOGLE');
    return res.status(200).json({result:result.result});
  }catch{return error(502,'GOOGLE')}
};
