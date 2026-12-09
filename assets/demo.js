"use strict";
(() => {
  const ASSETS = Object.freeze([
    {id:"BTC",label:"Bitcoin (BTC)",networks:["Bitcoin"]},
    {id:"ETH",label:"Ethereum (ETH)",networks:["Ethereum mainnet"]},
    {id:"XMR",label:"Monero (XMR)",networks:["Monero"]},
    {id:"BNB",label:"BNB (BNB)",networks:["BNB Smart Chain"]},
    {id:"SOL",label:"Solana (SOL)",networks:["Solana mainnet"]},
    {id:"XRP",label:"XRP (XRP)",networks:["XRP Ledger"]},
    {id:"TRX",label:"TRON (TRX)",networks:["TRON"]},
    {id:"DOGE",label:"Dogecoin (DOGE)",networks:["Dogecoin"]},
    {id:"USDC",label:"USD Coin (USDC)",networks:["Ethereum mainnet","Solana mainnet","Base"]},
    {id:"USDT",label:"Tether USD (USDT)",networks:["Ethereum mainnet","TRON","Solana mainnet"]},
    {id:"DAI",label:"DAI (DAI)",networks:["Ethereum mainnet"]}
  ]);
  const MAINTAINER_UNITS = "0.0055";
  // Not a payment destination: address intentionally absent until owner config and validation.
  const MAINTAINER_ADDRESSES = Object.freeze({});
  const $ = (id) => document.getElementById(id);
  const parseAmount = (raw) => {
    const s = String(raw).trim();
    if (!/^(?:0|[1-9]\d*)(?:\.\d{1,8})?$/.test(s)) return null;
    const [whole,dec=""] = s.split(".");
    const units = BigInt(whole)*100000000n + BigInt((dec+"00000000").slice(0,8));
    return units>0n && units<=1000000000000000000n ? units : null;
  };
  const formatUnits = (units) => {
    const s=(units/100000000n).toString(), d=(units%100000000n).toString().padStart(8,"0").replace(/0+$/,"");
    return d?s+"."+d:s;
  };
  const options = (selector, list) => {
    selector.replaceChildren();
    for(const item of list){const option=document.createElement("option");option.value=item.value;option.textContent=item.label;selector.append(option)}
  };
  const validMaintainer = (asset,network) => typeof MAINTAINER_ADDRESSES[asset.id+":"+network] === "string" && MAINTAINER_ADDRESSES[asset.id+":"+network].length>10;
  const assetEl=$("asset"),chainEl=$("chain"),maintainerEl=$("maintainer");
  options(assetEl, ASSETS.map(a=>({value:a.id,label:a.label})));
  function selected(){return ASSETS.find(a=>a.id===assetEl.value)||ASSETS[0]}
  function renderNetwork(){options(chainEl,selected().networks.map(n=>({value:n,label:n})));updateSummary()}
  function updateSummary(){
    const asset=selected(),amount=parseAmount($("amount").value);
    const ready=validMaintainer(asset,chainEl.value);
    maintainerEl.disabled=!ready;
    if(!ready) maintainerEl.checked=false;
    $("maintainer-status").textContent=ready?"Maintainer destination configured; optional contribution requires your separate approval.":"Maintainer address not configured for this asset and network. No contribution can be added.";
    $("creator-total").textContent=amount===null?"Invalid amount":formatUnits(amount)+" "+asset.id;
    const fee=maintainerEl.checked?550000n:0n;
    $("maintainer-total").textContent=formatUnits(fee)+" "+asset.id;
    $("grand-total").textContent=amount===null?"—":formatUnits(amount+fee)+" "+asset.id;
    $("request-status").textContent="";
  }
  assetEl.addEventListener("change",renderNetwork);
  chainEl.addEventListener("change",updateSummary);
  maintainerEl.addEventListener("change",updateSummary);
  $("amount").addEventListener("input",updateSummary);
  $("preview-request").addEventListener("click",()=>{
    const amount=parseAmount($("amount").value);
    $("request-status").textContent=amount===null?"Enter a valid positive amount with at most 8 decimal places.":("Demo only: "+formatUnits(amount)+" "+assetEl.value+" to creator on "+chainEl.value+". No network request or wallet transaction occurred.");
  });
  const profileFromStudio=()=>({schema:"ghostip.creator.v0",name:$("studio-name").value.trim().slice(0,80),bio:$("studio-bio").value.trim().slice(0,280),receivingAddress:$("studio-wallet").value.trim().slice(0,160)});
  function apply(profile) {
    const safeName=(typeof profile.name==="string"?profile.name:"").slice(0,80).trim();
    const safeBio=(typeof profile.bio==="string"?profile.bio:"").slice(0,280).trim();
    if(!safeName)throw new Error("Creator name is required");
    $("creator-name").textContent=safeName;
    $("creator-bio").textContent=safeBio;
    return {schema:"ghostip.creator.v0",name:safeName,bio:safeBio,receivingAddress:typeof profile.receivingAddress==="string"?profile.receivingAddress.slice(0,160):""};
  }
  $("apply-profile").addEventListener("click",()=>{try{apply(profileFromStudio());$("studio-status").textContent="Preview updated locally."}catch(e){$("studio-status").textContent=e.message}});
  $("download-profile").addEventListener("click",()=>{
    try {const json=JSON.stringify(apply(profileFromStudio()),null,2),blob=new Blob([json],{type:"application/json"}),url=URL.createObjectURL(blob),a=document.createElement("a");a.href=url;a.download="ghostip-creator-v0.json";a.click();setTimeout(()=>URL.revokeObjectURL(url),3000);$("studio-status").textContent="Profile JSON downloaded; this is not a signed identity."}catch(e){$("studio-status").textContent=e.message}
  });
  const escapeHtml=(s)=>String(s).replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
  const generateEmbed=()=>{
    const profile=apply(profileFromStudio());
    const address=profile.receivingAddress.trim();
    if(!address)throw new Error("Enter a public receiving address first.");
    if(address.length>160 || /[\s<>\u0000-\u001f]/.test(address))throw new Error("Invalid address characters. Never paste private keys or seed phrases.");
    const asset=selected();
    const network=chainEl.value;
    const name=escapeHtml(profile.name), publicAddress=escapeHtml(address);
    return '<aside aria-label="Cryptocurrency creator support" style="font:inherit;border:1px solid #769d91;border-radius:12px;padding:16px;max-width:420px;overflow-wrap:anywhere">'+
      '<strong>Support '+name+' with '+escapeHtml(asset.id)+'</strong>'+
      '<p>Network: '+escapeHtml(network)+'</p>'+
      '<p>Public receiving address:</p><code style="display:block;user-select:all;overflow-wrap:anywhere">'+publicAddress+'</code>'+
      '<p style="font-size:.85em">Copy the address into your own cryptocurrency wallet. Check the selected network and every character before sending. This is a portable address-only snippet; there is no automatic wallet payment, address validation, or transfer confirmation.</p>'+
      '</aside>';
  };
  $("generate-embed").addEventListener("click",()=>{
    try {$("embed-output").value=generateEmbed();$("studio-status").textContent="Self-contained HTML snippet generated locally. The address is not independently validated.";}
    catch(e){$("embed-output").value="";$("studio-status").textContent=e.message;}
  });
  $("copy-embed").addEventListener("click",async()=>{
    const content=$("embed-output").value;
    if(!content){$("studio-status").textContent="Generate a snippet first.";return;}
    try {await navigator.clipboard.writeText(content);$("studio-status").textContent="HTML embed code copied.";}
    catch { $("embed-output").focus();$("embed-output").select();$("studio-status").textContent="Clipboard unavailable; manually copy the selected HTML code."; }
  });
  $("share-preview").addEventListener("click",async()=>{
    try{
      const p=apply(profileFromStudio()),short={n:p.name,b:p.bio};const encoded=btoa(unescape(encodeURIComponent(JSON.stringify(short))));
      if(encoded.length>1800)throw new Error("Preview too large");
      const url=location.origin+location.pathname+"#p="+encodeURIComponent(encoded);
      await navigator.clipboard.writeText(url);$("studio-status").textContent="Shareable demo link copied; addresses are deliberately excluded.";
    }catch(e){$("studio-status").textContent="Copy unavailable in this browser: "+e.message}
  });
  try{
    const hash=location.hash;
    if(hash.startsWith("#p=")&&hash.length<2300){
      const data=JSON.parse(decodeURIComponent(escape(atob(decodeURIComponent(hash.slice(3))))));
      const p=apply({name:data.n,bio:data.b});
      $("studio-name").value=p.name;$("studio-bio").value=p.bio;
    }
  }catch{ $("studio-status").textContent="Invalid preview link ignored." }
  renderNetwork();
  window.GhosTipDemoTest={parseAmount,formatUnits,assetIds:ASSETS.map(a=>a.id),maintainerUnits:MAINTAINER_UNITS};
})();