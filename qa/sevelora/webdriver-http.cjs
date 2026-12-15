'use strict';
const http=require('node:http');
const MAX_RESPONSE=32*1024*1024;
const SESSION_DEADLINE_MS=15*60*1000;
const COMMAND_DEADLINE_MS=3*60*1000;
// Node fetch has a separate default 300 s headers deadline. WDA may
// actually be starting when this expires. Use a single absolute deadline.
function webdriverRequest(endpoint,method,path,body,deadlineMs){
  const origin=new URL(endpoint);
  if(origin.protocol!=='http:'||origin.hostname!=='127.0.0.1'||origin.username||origin.password||
     origin.pathname!=='/'||origin.search||origin.hash||!path.startsWith('/')||path.startsWith('//')||path.includes('\\'))
    throw Error('WebDriver endpoint must be the local test server');
  const budget=deadlineMs??(method==='POST'&&path==='/session'?SESSION_DEADLINE_MS:COMMAND_DEADLINE_MS);
  if(!Number.isSafeInteger(budget)||budget<1||budget>SESSION_DEADLINE_MS)throw Error('Invalid WebDriver deadline');
  const payload=body===undefined?null:Buffer.from(JSON.stringify(body));
  const started=Date.now();
  return new Promise((resolve,reject)=>{
    const req=http.request(new URL(path,origin),{
      method,agent:false,signal:AbortSignal.timeout(budget),
      headers:{'content-type':'application/json',...(payload?{'content-length':payload.length}:{})}
    },res=>{
      const chunks=[];let size=0;
      res.on('data',chunk=>{
        size+=chunk.length;
        if(size>MAX_RESPONSE){res.destroy(Error('WebDriver response exceeds limit'));return}
        chunks.push(chunk);
      });
      res.on('error',reject);
      res.on('aborted',()=>reject(Error('WebDriver response aborted')));
      res.on('end',()=>{
        let json;
        try{json=JSON.parse(Buffer.concat(chunks).toString('utf8'))}
        catch{reject(Error('WebDriver invalid response: '+res.statusCode));return}
        if(!json||typeof json!=='object'||res.statusCode<200||res.statusCode>=300||json.value?.error){
          // Some Apple driver errors have a W3C error code but no message
          // even when the transport returns HTTP 200. Preserve the code.
          const detail=[json?.value?.error,json?.value?.message].filter(v=>typeof v==='string'&&v).join(': ').slice(0,1000);
          reject(Error('WebDriver '+path+' HTTP '+res.statusCode+(detail?' '+detail:'')));return;
        }
        resolve(json);
      });
    });
    req.on('error',err=>{
      if(err.code==='ABORT_ERR')reject(Error('WebDriver deadline exceeded '+path+' after '+(Date.now()-started)+' ms'));
      else reject(err);
    });
    req.end(payload??undefined);
  });
}
module.exports={webdriverRequest,SESSION_DEADLINE_MS,COMMAND_DEADLINE_MS};
