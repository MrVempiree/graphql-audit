pub mod http;
use http::{json_escape, parse_url, request, Response, Url};
use std::time::Duration;

#[derive(Debug, Clone, PartialEq)]
pub struct Finding { pub severity: &'static str, pub check: &'static str, pub evidence: String, pub fix: &'static str }
fn f(sev:&'static str,check:&'static str,ev:String,fix:&'static str)->Finding{Finding{severity:sev,check,evidence:ev,fix}}

pub fn introspection_query()->&'static str{"{ __schema { queryType { name } types { name } } }"}
pub fn depth_query(depth:usize)->String{
    // Nested __type { fields { type { fields ... } } }
    let mut q="{ __type(name:\"Query\") { name".to_string();
    for _ in 0..depth.max(1){q.push_str(" fields { type { name"); }
    for _ in 0..depth.max(1){q.push_str(" } }"); }
    q.push_str(" } }"); q
}
pub fn alias_query(n:usize)->String{
    let mut q="{".to_string();
    for i in 0..n.max(1){q.push_str(&format!(" a{i}: __typename"));}
    q.push_str(" }"); q
}
pub fn batch_body(n:usize)->String{
    let one="{\"query\":\"{ __typename }\"}";
    format!("[{}]",vec![one;n.max(1)].join(","))
}
pub fn query_body(q:&str)->String{format!("{{\"query\":\"{}\"}}",json_escape(q))}
pub fn has_data(body:&str)->bool{body.contains("\"data\"")&&!body.contains("\"data\":null")}
pub fn has_errors(body:&str)->bool{body.contains("\"errors\"")}
pub fn type_names(body:&str)->Vec<String>{
    let mut out=Vec::new(); let mut rest=body;
    while let Some(p)=rest.find("\"name\""){
        let after=&rest[p+6..];
        if let Some(c)=after.find(':'){
            let v=after[c+1..].trim_start();
            if let Some(stripped)=v.strip_prefix('"'){
                if let Some(end)=stripped.find('"'){
                    let name=&stripped[..end];
                    if !name.is_empty()&&out.len()<8{out.push(name.to_string());}
                }
            }
        }
        rest=&rest[p+6..];
    } out
}
pub fn verbose_patterns(body:&str)->Vec<&'static str>{
    let low=body.to_lowercase(); let mut out=Vec::new();
    if low.contains("traceback")||low.contains("stack trace")||low.contains("at java."){out.push("stack trace");}
    if low.contains("sql syntax")||low.contains("sqlite3.")||low.contains("psycopg"){out.push("database error detail");}
    if body.contains("/var/www/")||(body.contains("/home/")&&body.contains(".py")){out.push("server file path");}
    if low.contains("exception")&&low.contains("error"){out.push("exception detail");}
    out
}
pub const PROTECTED_FIELDS:&[&str]=&["me","viewer","currentUser","admin","users"];
pub const NEAR_MISS:&[&str]=&["usr","userr","meee","viewr","adminn","currenUser"];

pub struct Auditor{pub url:Url,pub path:String,pub headers:Vec<(String,String)>,pub timeout:Duration,
    pub depth:usize,pub aliases:usize,pub batch:usize,pub requests:usize,pub last_error:Option<String>}
impl Auditor{
    pub fn new(target:&str,headers:Vec<(String,String)>,timeout:Duration)->Result<Self,String>{
        let url=parse_url(target)?;
        let path=if url.base_path.is_empty(){"/graphql".to_string()}else{url.base_path.clone()};
        Ok(Self{url,path,headers,timeout,depth:12,aliases:50,batch:5,requests:0,last_error:None})
    }
    fn post(&mut self,body:&str,auth:bool)->Option<Response>{
        self.requests+=1;
        let h=if auth{self.headers.clone()}else{
            self.headers.iter().filter(|(k,_)|{
                let k=k.to_lowercase();k!="authorization"&&k!="cookie"&&!k.contains("api-key")&&!k.contains("apikey")
            }).cloned().collect()};
        match request(&self.url,"POST",&self.path,&h,Some(body),self.timeout){Ok(r)=>Some(r),Err(e)=>{self.last_error=Some(e);None}}
    }
    pub fn audit(&mut self)->Result<Vec<Finding>,String>{
        let pre=self.post(&query_body("{ __typename }"),true).ok_or_else(||match &self.last_error{Some(e)=>format!("endpoint unreachable: {e}"),None=>"endpoint unreachable".to_string()})?;
        if pre.status>=500&&!has_data(&pre.body){/* still continue probes */}
        let mut out=Vec::new();
        // Introspection
        let mut introspection=false;
        if let Some(r)=self.post(&query_body(introspection_query()),true){
            if r.status==200&&r.body.contains("__schema")&&has_data(&r.body){
                introspection=true;
                out.push(f("Medium","introspection-enabled",
                    format!("full __schema query succeeded; types e.g. {:?}",type_names(&r.body)),
                    "Disable introspection in production or restrict to authenticated admins."));
            }
            self.verbose(&r,&mut out);
        }
        // Depth (only meaningful if schema reachable)
        if introspection{
            if let Some(r)=self.post(&query_body(&depth_query(self.depth)),true){
                if r.status==200&&has_data(&r.body)&&!has_errors(&r.body){
                    out.push(f("Medium","query-depth-unlimited",
                        format!("query nested {} levels executed with no depth error",self.depth),
                        "Enforce query depth and complexity limits."));
                }
            }
        }
        // Aliases
        if let Some(r)=self.post(&query_body(&alias_query(self.aliases)),true){
            if r.status==200&&has_data(&r.body)&&!has_errors(&r.body){
                out.push(f("Low","alias-overloading",
                    format!("{} aliases executed in one query",self.aliases),
                    "Limit aliases/complexity per operation."));
            }
        }
        // Batching
        if let Some(r)=self.post(&batch_body(self.batch),true){
            let trimmed=r.body.trim_start();
            if r.status==200&&trimmed.starts_with('[')&&r.body.matches("__typename").count()>=2{
                out.push(f("Medium","batching-enabled",
                    format!("array of {} operations executed in one request",self.batch),
                    "Disable operation batching or cap batch size with rate limits."));
            }
        }
        // Field suggestions
        for name in NEAR_MISS{
            let q=format!("{{ {name} }}");
            if let Some(r)=self.post(&query_body(&q),true){
                if r.body.to_lowercase().contains("did you mean"){
                    out.push(f("Low","field-suggestion-leakage",
                        format!("near-miss field '{name}' returned a Did-you-mean suggestion"),
                        "Disable field suggestions in production errors."));
                    break;
                }
            }
        }
        // Unauthenticated protected fields (auth stripped, values never echoed)
        let mut exposed=Vec::new();
        for field in PROTECTED_FIELDS{
            let q=format!("{{ {field} {{ __typename }} }}");
            if let Some(r)=self.post(&query_body(&q),false){
                if r.status==200&&has_data(&r.body)&&r.body.contains(&format!("\"{field}\""))
                   &&!r.body.contains(&format!("\"{field}\":null")){
                    exposed.push(*field);
                }
            }
        }
        if !exposed.is_empty(){
            out.push(f("High","unauthenticated-protected-field",
                format!("field(s) {exposed:?} returned data with no auth headers (values not reproduced)"),
                "Require authentication and per-object authorisation in resolvers."));
        }
        // Verbose error probe
        if let Some(r)=self.post(&query_body("{ __nonexistent_field_xyz }"),true){
            self.verbose(&r,&mut out);
        }
        out.sort_by_key(|x|sev_rank(x.severity));
        out.dedup_by(|a,b|a.check==b.check&&a.evidence==b.evidence);
        Ok(out)
    }
    fn verbose(&self,r:&Response,out:&mut Vec<Finding>){
        for p in verbose_patterns(&r.body){
            out.push(f("Medium","verbose-errors",
                format!("error response discloses {p}"),
                "Return generic GraphQL errors; log detail server-side."));
        }
    }
}
pub fn sev_rank(s:&str)->u8{match s{"Critical"=>0,"High"=>1,"Medium"=>2,"Low"=>3,_=>4}}
pub fn to_json(target:&str,findings:&[Finding],requests:usize)->String{
    let mut s=format!("{{\"target\":\"{}\",\"requests\":{},\"finding_count\":{},\"findings\":[",
        json_escape(target),requests,findings.len());
    for (i,x) in findings.iter().enumerate(){
        if i>0{s.push(',');}
        s.push_str(&format!("{{\"severity\":\"{}\",\"check\":\"{}\",\"evidence\":\"{}\",\"fix\":\"{}\"}}",
            x.severity,x.check,json_escape(&x.evidence),json_escape(x.fix)));
    }
    s.push_str("]}"); s
}
