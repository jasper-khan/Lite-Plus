import{eS as x,ed as r,dV as o,bl as v,Q as w,L as T}from"./entry-index-de2mcGKE.js";import{f as b,g as S}from"./chunk-themeConfiguration-BbQG31rA.js";const p="lite-theme-raw",g="allow-scripts";function R(a){return`<!doctype html><html><head><meta charset="utf-8"><style>html,body{margin:0;height:100%;background:transparent}</style></head><body><script>(function(){
  var parentOrigin = ${JSON.stringify(a)};
  var allowedType = ${JSON.stringify(p)};
  window.addEventListener("message", function(event) {
    if (event.source !== window.parent) return;
    if (event.origin !== parentOrigin) return;
    var data = event.data;
    if (!data || data.type !== allowedType || typeof data.html !== "string") return;
    var frame = document.createElement("iframe");
    frame.setAttribute("sandbox", ${JSON.stringify(g)});
    frame.setAttribute("title", "Theme raw content");
    frame.style.cssText = "position:fixed;inset:0;width:100%;height:100%;border:0;";
    frame.srcdoc = data.html;
    document.body.replaceChildren(frame);
  });
})();<\/script></body></html>`}const A=()=>{const{publicInfo:a}=x(),s=a==null?void 0:a.theme,[i,c]=r.useState(""),[y,l]=r.useState(!0),[d,f]=r.useState(null),m=r.useRef(null),u=R(window.location.origin);return r.useEffect(()=>{let e=!1;async function n(){if(!s){c(""),l(!1);return}l(!0),f(null);try{const t=await b(s,{cache:"no-cache"});if(!t.ok)throw new Error(`HTTP ${t.status}`);const E=await t.json(),h=S(E.configuration);if(!h.trim())throw new Error("Raw theme content is empty");e||c(h)}catch(t){e||(c(""),f(t instanceof Error?t.message:"Failed to load raw theme"))}finally{e||l(!1)}}return n(),()=>{e=!0}},[s]),r.useEffect(()=>{const e=m.current;if(!e||!i)return;const n=()=>{var t;(t=e.contentWindow)==null||t.postMessage({type:p,html:i},"*")};return e.addEventListener("load",n),n(),()=>{e.removeEventListener("load",n)}},[i,u]),y?o.jsx(v,{}):d?o.jsx(w.Root,{color:"red",children:o.jsx(w.Text,{children:d})}):o.jsx(T,{className:"h-full min-h-[calc(100vh-96px)]",children:o.jsx("iframe",{ref:m,title:"Theme raw sandbox",srcDoc:u,sandbox:g,className:"h-full min-h-[calc(100vh-96px)] w-full border-0"})})};export{A as default};
