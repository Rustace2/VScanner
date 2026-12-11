export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (url.pathname === "/api/scan" && request.method === "POST") return scan(request, env);
    if (url.pathname === "/api/report" && request.method === "GET") return report(request, env);
    if (url.pathname.startsWith("/api/")) return json({error:"Nieznany endpoint API."},404);
    return env.ASSETS.fetch(request);
  }
};

async function scan(request, env) {
  if (!env.VT_API_KEY) return json({error:"Brak konfiguracji klucza VirusTotal. Dodaj sekret VT_API_KEY w ustawieniach Worker."},500);
  let form;
  try { form = await request.formData(); } catch { return json({error:"Nieprawidłowy formularz pliku."},400); }
  const file=form.get("file");
  if (!(file instanceof File)) return json({error:"Nie wybrano pliku."},400);
  if (!file.size) return json({error:"Plik jest pusty."},400);
  if (file.size>32*1024*1024) return json({error:"Limit skanera to 32 MB na plik."},413);
  const body=new FormData(); body.append("file",file,file.name||"upload.bin");
  const upstream=await fetch("https://www.virustotal.com/api/v3/files",{method:"POST",headers:{"x-apikey":env.VT_API_KEY},body});
  const data=await upstream.json().catch(()=>({}));
  if(!upstream.ok)return json({error:data?.error?.message||`VirusTotal zwrócił błąd ${upstream.status}.`},upstream.status===429?429:502);
  return json({analysisId:data?.data?.id});
}
async function report(request,env){
  if(!env.VT_API_KEY)return json({error:"Brak konfiguracji klucza VirusTotal."},500);
  const id=new URL(request.url).searchParams.get("id");
  if(!id||id.length>500||!/^[A-Za-z0-9_=-]+$/.test(id))return json({error:"Nieprawidłowy identyfikator analizy."},400);
  const r=await fetch(`https://www.virustotal.com/api/v3/analyses/${encodeURIComponent(id)}`,{headers:{"x-apikey":env.VT_API_KEY}});
  const a=await r.json().catch(()=>({}));
  if(!r.ok)return json({error:a?.error?.message||"Nie udało się pobrać statusu analizy."},502);
  if(a?.data?.attributes?.status!=="completed")return json({status:a?.data?.attributes?.status||"queued"});
  const sha=a?.data?.attributes?.meta?.file_info?.sha256;
  if(!sha)return json({status:"completed",report:null});
  const fr=await fetch(`https://www.virustotal.com/api/v3/files/${sha}`,{headers:{"x-apikey":env.VT_API_KEY}});
  const fd=await fr.json().catch(()=>({}));
  if(!fr.ok)return json({error:fd?.error?.message||"Analiza zakończona, ale nie udało się pobrać raportu."},502);
  return json({status:"completed",report:fd.data});
}
function json(data,status=200){return new Response(JSON.stringify(data),{status,headers:{"content-type":"application/json; charset=utf-8","cache-control":"no-store"}});}
