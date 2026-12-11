import{c as a}from"./chunk-nodeOrder-BVJPRLTK.js";const o=e=>e==null?"":String(e).trim().toLocaleLowerCase();function c(e){return[e.name,e.ipv4,e.ipv6,e.group,e.remark,e.tags].map(o).filter(Boolean).join(`
`)}function i(e,t){const r=o(t);return r===""||c(e).includes(r)}function m(e){return[...e].sort(a)}export{i as m,m as o};
