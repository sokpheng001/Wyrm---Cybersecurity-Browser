#------------------------------------------------------------------------------
# Wyrm — wyrm/pages.py
# Part of Wyrm, the privacy & security browser by ByKh R&D Group (https://bykh.org)
# Copyright (c) 2023-present ByKh R&D Group. Licensed under the MIT License (see LICENSE).
# Authors: Oda, Kwan, Kim, Lida, Naly, Buri
#------------------------------------------------------------------------------
"""HTML for internal wyrm:// pages (start page, paper search, error pages), Carbon-style."""
from __future__ import annotations

import base64
import math
import secrets
from html import escape
from urllib.parse import quote, urlparse


def _wx_tip(wx: dict) -> str:
    """Tooltip for the start-page temperature: what it is, where it was measured and how fresh it is."""
    obs = (wx.get("observed") or "")[-5:]   # "HH:MM" of the reading, local to the place
    if wx.get("station"):
        src = f" · measured at {wx['station']} weather station ({wx.get('station_km', 0)} km away)"
    else:
        src = " · forecast-model estimate (no weather station nearby)"
    return ("Current air temperature (not 'feels like')" + src + (f" · {obs}" if obs else "")
            + " · refreshes every 15 minutes")


def _loc_tip(wx: dict) -> str:
    """Tooltip for the start-page city: how the location was found."""
    return {"ip": "Approximate — guessed from your internet connection, which often points to your provider's "
                  "hub city (e.g. Seoul). Click to choose how you're located: device, internet or a specific city.",
            "device": "Detected by your device's location service. Click to change how you're located.",
            "wifi": "Detected from nearby Wi-Fi networks. Click to change how you're located.",
            "manual": "A city you chose. Click to change how you're located.",
            }.get(wx.get("loc_source", ""), "Click to choose how you're located: device, internet or a city")


def _round_temp(c: float) -> int:
    """Round a temperature to a whole degree for display. Python's round() uses banker's rounding (round half to
    even), so 20.5 -> 20 but 21.5 -> 22 — which looks wrong next to a phone's weather app. Round half up instead
    (20.5 -> 21), matching every weather app; -0.5 -> 0 (no "-0")."""
    return math.floor(float(c) + 0.5)

# Random 4K hacker / cybersecurity / technology / quantum wallpaper, fetched live via the wyrm://bg
# handler (same-origin, never blocked/cached). It also auto-rotates every 30 minutes on open start pages.
BG_SOURCES = [
    "https://loremflickr.com/3840/2160/hacker,cybersecurity,technology,quantum,circuit,matrix,code",
    "https://picsum.photos/3840/2160",
]
# Live wallpapers drawn by Wyrm itself (HTML5 Canvas) — original code, MIT, no third-party video/licensing.
ANIM_SCENES = {
    "wyrm": "Wyrm",
    "wyrmlight": "Wyrm light",
    "matrix": "Matrix rain",
    "terminal": "Terminal",
    "circuit": "Circuit board",
    "network": "Particle network",
    "glitch": "CRT glitch",
    "aurora": "Aurora",
    "starfield": "Starfield",
}

# CSS thumbnails that evoke each live wallpaper (shown on the Customize cards instead of one generic gradient)
SCENE_THUMBS = {
    "weather": ("radial-gradient(circle at 78% 26%,#fff7cc 7%,rgba(255,224,130,.5) 12%,transparent 20%),"
                "linear-gradient(#2b6cb0,#a7cce8)"),
    "wyrm": ("radial-gradient(at 70% 30%,rgba(15,98,254,.45),transparent 60%),"
             "url(\"data:image/svg+xml;utf8,<svg xmlns='http://www.w3.org/2000/svg' width='24' height='42'>"
             "<path d='M12 0l12 7v14l-12 7-12-7V7z M12 28v14' fill='none' stroke='%2378a9ff' stroke-opacity='.35'/>"
             "</svg>\") 0 0/12px 21px,linear-gradient(#0b0f1a,#060810)"),
    "wyrmlight": ("radial-gradient(at 70% 30%,rgba(15,98,254,.28),transparent 60%),"
                  "url(\"data:image/svg+xml;utf8,<svg xmlns='http://www.w3.org/2000/svg' width='24' height='42'>"
                  "<path d='M12 0l12 7v14l-12 7-12-7V7z M12 28v14' fill='none' stroke='%232850a0' stroke-opacity='.4'/>"
                  "</svg>\") 0 0/12px 21px,linear-gradient(#f5f7fc,#e4e9f3)"),
    "aurora": ("radial-gradient(at 30% 40%,rgba(32,200,120,.55),transparent 55%),"
               "radial-gradient(at 72% 62%,rgba(130,80,255,.55),transparent 55%),#05070d"),
    "matrix": "repeating-linear-gradient(90deg,#00e676 0 1px,transparent 1px 9px),#05070d",
    "terminal": ("repeating-linear-gradient(0deg,rgba(0,230,118,.14) 0 1px,transparent 1px 4px),"
                 "linear-gradient(#071018,#05080c)"),
    "circuit": ("linear-gradient(90deg,transparent 45%,rgba(15,98,254,.55) 45% 55%,transparent 55%),"
                "linear-gradient(0deg,transparent 45%,rgba(15,98,254,.4) 45% 55%,transparent 55%),#06111a"),
    "network": "radial-gradient(#78a9ff 1.4px,transparent 1.6px) 0 0/15px 15px,#070b12",
    "glitch": ("linear-gradient(0deg,transparent 38%,rgba(15,98,254,.45) 38% 46%,transparent 46%),"
               "repeating-linear-gradient(0deg,rgba(0,0,0,.35) 0 2px,transparent 2px 4px),#0a0f14"),
    "starfield": "radial-gradient(#ffffff 1px,transparent 1.5px) 0 0/20px 20px,#04060a",
}


def _anim_js(scene: str) -> str:
    """Self-contained Canvas animation for the start-page background. Pauses when the tab is hidden."""
    common = """(function(){var c=document.getElementById('bgcanvas');if(!c)return;var x=c.getContext('2d');
document.body.classList.remove('bg-daylight','bg-light');  // only the bright/light scenes re-add these (lift the dark scrim)
var W,H,DPR=Math.min(window.devicePixelRatio||1,1.5),reinit=null;  // cap DPR: an ambient wallpaper doesn't need
// full 2x pixel density, and 1.5x fills ~44% fewer pixels per frame on a HiDPI laptop (big GPU/battery saving)
function vw(){return window.innerWidth||document.documentElement.clientWidth||document.body&&document.body.clientWidth||0;}
function vh(){return window.innerHeight||document.documentElement.clientHeight||document.body&&document.body.clientHeight||0;}
function size(){var w=vw()*DPR,h=vh()*DPR;if(w===W&&h===H)return;W=c.width=w;H=c.height=h;if(reinit)reinit();}
size();addEventListener('resize',size);
// The inline script can run before the page has laid out (innerWidth 0 -> a 0x0 canvas that never redraws);
// a ResizeObserver re-runs size() the moment the viewport gets a real size, and on every later change.
if(window.ResizeObserver){try{new ResizeObserver(size).observe(document.documentElement);}catch(e){}}
else{var _n=0,_p=setInterval(function(){size();if(++_n>40||(W&&H))clearInterval(_p);},50);}
var run=true;
// Smooth scrolling: while the page is being scrolled, hold the animation on its current frame (redrawing the
// canvas under the blurred glass cards every frame is what made scrolling stutter); it resumes right after.
var _scr=0,_raf=window.requestAnimationFrame.bind(window),_last=0;
// Adaptive frame rate. A 60-144fps canvas loop is a real CPU/GPU + battery drain that can thermally throttle a
// laptop and make the whole browser feel laggy; an ambient background never needs full frame rate. We cap at
// ~30fps on a capable machine, but MEASURE how long each frame costs and back off toward ~15fps when a frame
// runs slow (a weak/old/busy computer), recovering when it speeds up — so the wallpaper never drags the machine
// down. If the OS asks to reduce motion, we idle at ~8fps. The loop also holds still while the page is scrolled.
var _fast=1000/30,_slow=1000/15,_reduce=false;
try{_reduce=!!(window.matchMedia&&matchMedia('(prefers-reduced-motion: reduce)').matches);}catch(e){}
var _min=_reduce?1000/8:_fast,_perf=(window.performance&&performance.now)?performance:null;
addEventListener('scroll',function(){_scr=Date.now();},{passive:true,capture:true});
addEventListener('wheel',function(){_scr=Date.now();},{passive:true});
var requestAnimationFrame=function(cb){if(Date.now()-_scr<180)return setTimeout(function(){_raf(cb);},180);
return _raf(function(ts){var now=ts||Date.now();if(now-_last>=_min){_last=now;
var t0=_perf?_perf.now():0;cb(ts);
if(_perf&&!_reduce){var cost=_perf.now()-t0;  // >14ms/frame means this machine is struggling: lower the fps a step
if(cost>14&&_min<_slow)_min+=2;else if(cost<6&&_min>_fast)_min-=2;}
}else{requestAnimationFrame(cb);}});};
document.addEventListener('visibilitychange',function(){run=!document.hidden;if(run)requestAnimationFrame(frame);});
// Pause ONLY when the page is genuinely not on screen (tab switched away, window minimised) via
// visibilitychange above. We deliberately do NOT pause on window 'blur': blur also fires when another
// widget in the SAME window takes focus (the security panel, the address bar, the DevTools dock) while
// the start page is still fully visible. Pausing there froze the wallpaper, and a later zoom resized the
// canvas (innerWidth changes with zoom) -> size() cleared it via reinit() with the loop stopped, leaving
// the bare dark page base showing until the page was clicked again. Keeping the loop running while visible
// costs little (adaptive ~30fps cap + scroll hold) and keeps the background correct across focus changes.
// ---- shared helpers for realistic weather scenes ----
function skyGrad(a,b){var g=x.createLinearGradient(0,0,0,H);g.addColorStop(0,a);g.addColorStop(1,b);x.fillStyle=g;x.fillRect(0,0,W,H);}
// Natural, Apple-Weather-style clouds: each cloud is painted once into an offscreen sprite from dozens of
// soft, overlapping puffs (a dome with a flat base), shaded light-on-top / grey-underneath, then blurred.
// Frames just drawImage the cached sprite, so drifting many clouds stays cheap.
var _cc={},_ccn=0;
function _rng(s){return function(){s=(s+0x6D2B79F5)|0;var t=Math.imul(s^(s>>>15),1|s);t=(t+Math.imul(t^(t>>>7),61|t))^t;return((t^(t>>>14))>>>0)/4294967296;};}
function cloudSprite(sc,br,seed){br=Math.max(40,Math.min(250,Math.round(br/10)*10));sc=Math.round(sc*10)/10;var k=sc+'|'+br+'|'+seed;if(_cc[k])return _cc[k];
if(++_ccn>48){_cc={};_ccn=1;}
var w=Math.max(16,Math.round(420*sc*DPR)),h=Math.max(8,Math.round(210*sc*DPR)),r=_rng(seed*7919+13);
var cv=document.createElement('canvas');cv.width=w;cv.height=h;var g=cv.getContext('2d'),base=h*(0.70+0.06*r());
function puff(px,py,rad,a){var gr=g.createRadialGradient(px,py,0,px,py,rad);gr.addColorStop(0,'rgba(255,255,255,'+a+')');gr.addColorStop(0.5,'rgba(255,255,255,'+(a*0.6)+')');gr.addColorStop(1,'rgba(255,255,255,0)');g.fillStyle=gr;g.beginPath();g.arc(px,py,rad,0,7);g.fill();}
var lump=0.55+0.45*r(),n=56+Math.floor(r()*20),P=[];
for(var i=0;i<n;i++){var u=0.1+0.8*r(),dome=Math.pow(Math.sin(Math.PI*u),0.8)*(0.75+0.25*Math.sin(u*9+seed));
var rad=h*(0.07+0.14*dome*lump)*(0.65+0.7*r()),py=base-rad*0.3-dome*h*0.34*Math.sqrt(r())*lump;P.push([w*u,py,rad]);puff(w*u,py,rad,0.42+0.2*r());}
for(var i=0;i<14;i++){var u=0.05+0.9*r();puff(w*u,base-h*0.05*r(),h*(0.05+0.08*r()),0.10+0.10*r());}  // thin wispy edges
g.globalCompositeOperation='source-atop';
var lt=Math.min(255,br+22),R=function(f,c){return (Math.min(255,br*f+c))|0;};
var sh=g.createLinearGradient(0,h*0.12,0,base+h*0.06);
sh.addColorStop(0,'rgb('+lt+','+lt+','+Math.min(255,lt+4)+')');sh.addColorStop(0.45,'rgb('+R(0.96,2)+','+R(0.96,3)+','+R(0.98,6)+')');
sh.addColorStop(0.8,'rgb('+R(0.79,0)+','+R(0.81,0)+','+R(0.85,0)+')');sh.addColorStop(1,'rgb('+R(0.65,0)+','+R(0.68,0)+','+R(0.73,0)+')');
g.fillStyle=sh;g.fillRect(0,0,w,h);
// relief: each billow is sunlit on top and shaded underneath, which carves the soft creases real cumulus has
P.sort(function(p,q){return q[1]-p[1];});var sc0='rgba('+R(0.58,0)+','+R(0.62,0)+','+R(0.68,0)+',';
for(var i=0;i<P.length;i++){var q=P[i],px=q[0],py=q[1],rr=q[2];
var d=g.createRadialGradient(px,py+rr*0.55,0,px,py+rr*0.55,rr*0.95);d.addColorStop(0,sc0+'0.22)');d.addColorStop(1,sc0+'0)');g.fillStyle=d;g.fillRect(px-rr,py-rr*0.4,rr*2,rr*2);
var l=g.createRadialGradient(px-rr*0.15,py-rr*0.35,0,px-rr*0.15,py-rr*0.35,rr*0.75);l.addColorStop(0,'rgba(255,255,255,'+(0.22*Math.min(1,lt/200))+')');l.addColorStop(1,'rgba(255,255,255,0)');g.fillStyle=l;g.fillRect(px-rr,py-rr*1.1,rr*2,rr*1.5);}
g.globalCompositeOperation='destination-out';var fb=g.createLinearGradient(0,base-h*0.03,0,base+h*0.14);fb.addColorStop(0,'rgba(0,0,0,0)');fb.addColorStop(1,'rgba(0,0,0,1)');g.fillStyle=fb;g.fillRect(0,base-h*0.03,w,h);
var out=document.createElement('canvas');out.width=w;out.height=h;var o=out.getContext('2d');o.filter='blur('+Math.max(1,(2.2*sc*DPR)|0)+'px)';o.drawImage(cv,0,0);
return _cc[k]=out;}
function cloud(cx,cy,sc,a,br,seed){var s=cloudSprite(sc,br||236,seed||0);x.globalAlpha=Math.max(0,Math.min(1,a));x.drawImage(s,cx-s.width/2,cy-s.height*0.62);x.globalAlpha=1;}
function vignette(a){var g=x.createRadialGradient(W/2,H*0.4,H*0.2,W/2,H*0.52,H);g.addColorStop(0,'rgba(0,0,0,0)');g.addColorStop(1,'rgba(0,0,0,'+(a||0.3)+')');x.fillStyle=g;x.fillRect(0,0,W,H);}
"""
    scenes = {
        # Wyrm's own wallpaper: night-blue, a fine hexagon grid (the logo's hexagon), a large faint WYRM wordmark,
        # and a soft glow drifting across the grid. Colours follow the team mode (the page's --btn accent).
        # Static layers are drawn once per size into offscreen canvases; frames only composite them (~30 fps).
        "wyrm": """var base=null,lit=null,glow=null,t=0,odd=false,acc='#0f62fe';
try{var v=getComputedStyle(document.documentElement).getPropertyValue('--btn').trim();if(v)acc=v;}catch(e){}
function rgb(h){h=h.replace('#','');if(h.length===3)h=h.split('').map(function(c){return c+c;}).join('');
var n=parseInt(h,16);return [(n>>16)&255,(n>>8)&255,n&255];}
var A=rgb(acc);function ac(a){return 'rgba('+A[0]+','+A[1]+','+A[2]+','+a+')';}
function hexes(g,r,style,lw){g.strokeStyle=style;g.lineWidth=lw;g.beginPath();
var w=Math.sqrt(3)*r,h=1.5*r;for(var row=-1;row*h<H+r*2;row++){for(var col=-1;col*w<W+w;col++){
var cx=col*w+(row%2?w/2:0),cy=row*h;for(var k=0;k<6;k++){var an=Math.PI/180*(60*k-30),px=cx+r*Math.cos(an),py=cy+r*Math.sin(an);
if(k===0)g.moveTo(px,py);else g.lineTo(px,py);}g.closePath();}}g.stroke();}
function mk(){var o=document.createElement('canvas');o.width=W;o.height=H;return o;}
reinit=function(){if(!W||!H)return;var r=Math.max(26,Math.min(W,H)/26);
base=mk();var b=base.getContext('2d');var g=b.createLinearGradient(0,0,0,H);g.addColorStop(0,'#0b0f1a');g.addColorStop(1,'#05070d');
b.fillStyle=g;b.fillRect(0,0,W,H);var rg=b.createRadialGradient(W*0.78,H*0.12,0,W*0.78,H*0.12,Math.max(W,H)*0.7);
rg.addColorStop(0,ac(0.22));rg.addColorStop(1,ac(0));b.fillStyle=rg;b.fillRect(0,0,W,H);
hexes(b,r,'rgba(120,150,200,0.07)',DPR);
var fs=Math.min(W*0.24,H*0.36);b.font='600 '+fs+'px "IBM Plex Sans","Helvetica Neue",Arial,sans-serif';
try{b.letterSpacing=(fs*0.06)+'px';}catch(e){}b.textAlign='center';b.textBaseline='alphabetic';
var ty=H-fs*0.1,fg=b.createLinearGradient(0,ty-fs*0.75,0,ty);fg.addColorStop(0,ac(0.30));fg.addColorStop(1,ac(0.04));
b.fillStyle=fg;b.fillText('WYRM',W/2,ty);b.strokeStyle=ac(0.55);b.lineWidth=Math.max(1.2,1.2*DPR);b.strokeText('WYRM',W/2,ty);
lit=mk();hexes(lit.getContext('2d'),r,ac(0.55),1.4*DPR);glow=mk();};
reinit();if(document.fonts&&document.fonts.ready)document.fonts.ready.then(function(){reinit();});
function frame(){if(!run)return;odd=!odd;if(odd||!base){requestAnimationFrame(frame);return;}t+=0.008;
x.drawImage(base,0,0);var gx=W*(0.5+0.42*Math.sin(t*0.7)),gy=H*(0.45+0.3*Math.sin(t*0.45+1.3)),R=Math.max(W,H)*0.28;
var q=glow.getContext('2d');q.globalCompositeOperation='source-over';q.clearRect(0,0,W,H);q.drawImage(lit,0,0);
q.globalCompositeOperation='destination-in';var m=q.createRadialGradient(gx,gy,0,gx,gy,R);
m.addColorStop(0,'rgba(0,0,0,1)');m.addColorStop(1,'rgba(0,0,0,0)');q.fillStyle=m;q.fillRect(0,0,W,H);
x.drawImage(glow,0,0);requestAnimationFrame(frame);}frame();""",
        # Wyrm, light: the same hexagon grid and WYRM wordmark on a soft white backdrop. It sets .bg-light so the
        # start page lifts its dark legibility scrim and switches to dark text — a genuinely white wallpaper.
        "wyrmlight": """document.body.classList.add('bg-light');var base=null,lit=null,glow=null,t=0,odd=false,acc='#0f62fe';
try{var v=getComputedStyle(document.documentElement).getPropertyValue('--btn').trim();if(v)acc=v;}catch(e){}
function rgb(h){h=h.replace('#','');if(h.length===3)h=h.split('').map(function(c){return c+c;}).join('');
var n=parseInt(h,16);return [(n>>16)&255,(n>>8)&255,n&255];}
var A=rgb(acc);function ac(a){return 'rgba('+A[0]+','+A[1]+','+A[2]+','+a+')';}
function hexes(g,r,style,lw){g.strokeStyle=style;g.lineWidth=lw;g.beginPath();
var w=Math.sqrt(3)*r,h=1.5*r;for(var row=-1;row*h<H+r*2;row++){for(var col=-1;col*w<W+w;col++){
var cx=col*w+(row%2?w/2:0),cy=row*h;for(var k=0;k<6;k++){var an=Math.PI/180*(60*k-30),px=cx+r*Math.cos(an),py=cy+r*Math.sin(an);
if(k===0)g.moveTo(px,py);else g.lineTo(px,py);}g.closePath();}}g.stroke();}
function mk(){var o=document.createElement('canvas');o.width=W;o.height=H;return o;}
reinit=function(){if(!W||!H)return;var r=Math.max(26,Math.min(W,H)/26);
base=mk();var b=base.getContext('2d');var g=b.createLinearGradient(0,0,0,H);g.addColorStop(0,'#f5f7fc');g.addColorStop(1,'#e4e9f3');
b.fillStyle=g;b.fillRect(0,0,W,H);var rg=b.createRadialGradient(W*0.78,H*0.12,0,W*0.78,H*0.12,Math.max(W,H)*0.7);
rg.addColorStop(0,ac(0.16));rg.addColorStop(1,ac(0));b.fillStyle=rg;b.fillRect(0,0,W,H);
hexes(b,r,'rgba(40,70,130,0.09)',DPR);
var fs=Math.min(W*0.24,H*0.36);b.font='600 '+fs+'px "IBM Plex Sans","Helvetica Neue",Arial,sans-serif';
try{b.letterSpacing=(fs*0.06)+'px';}catch(e){}b.textAlign='center';b.textBaseline='alphabetic';
var ty=H-fs*0.1,fg=b.createLinearGradient(0,ty-fs*0.75,0,ty);fg.addColorStop(0,ac(0.62));fg.addColorStop(1,ac(0.14));
b.fillStyle=fg;b.fillText('WYRM',W/2,ty);b.strokeStyle=ac(0.72);b.lineWidth=Math.max(1.2,1.2*DPR);b.strokeText('WYRM',W/2,ty);
lit=mk();hexes(lit.getContext('2d'),r,ac(0.6),1.4*DPR);glow=mk();};
reinit();if(document.fonts&&document.fonts.ready)document.fonts.ready.then(function(){reinit();});
function frame(){if(!run)return;odd=!odd;if(odd||!base){requestAnimationFrame(frame);return;}t+=0.008;
x.drawImage(base,0,0);var gx=W*(0.5+0.42*Math.sin(t*0.7)),gy=H*(0.45+0.3*Math.sin(t*0.45+1.3)),R=Math.max(W,H)*0.28;
var q=glow.getContext('2d');q.globalCompositeOperation='source-over';q.clearRect(0,0,W,H);q.drawImage(lit,0,0);
q.globalCompositeOperation='destination-in';var m=q.createRadialGradient(gx,gy,0,gx,gy,R);
m.addColorStop(0,'rgba(0,0,0,1)');m.addColorStop(1,'rgba(0,0,0,0)');q.fillStyle=m;q.fillRect(0,0,W,H);
x.drawImage(glow,0,0);requestAnimationFrame(frame);}frame();""",
        "aurora": """var t=0;function frame(){if(!run)return;t+=0.003;
var g=x.createLinearGradient(0,0,W,H);
function col(p,a){return 'rgba('+Math.round(20+40*Math.sin(t+p))+','+Math.round(60+120*Math.sin(t*1.3+p))+','+Math.round(120+120*Math.sin(t*0.7+p))+','+a+')';}
g.addColorStop(0,'#05070d');g.addColorStop(1,'#0b1020');x.fillStyle=g;x.fillRect(0,0,W,H);
for(var i=0;i<4;i++){var gy=x.createRadialGradient(W*(0.3+0.2*Math.sin(t+i)),H*(0.4+0.3*Math.cos(t*0.8+i)),0,W*0.5,H*0.5,W*0.6);
gy.addColorStop(0,col(i*1.7,0.22));gy.addColorStop(1,'rgba(0,0,0,0)');x.fillStyle=gy;x.fillRect(0,0,W,H);}
requestAnimationFrame(frame);}frame();""",
        "matrix": """var fs=16*DPR,cols=0,y=[],ch='01<>/*[]{}#$%&';
reinit=function(){x.fillStyle='#05070d';x.fillRect(0,0,W,H);fs=16*DPR;cols=Math.floor(W/fs);y=[];for(var i=0;i<cols;i++)y[i]=Math.random()*H/fs;};reinit();
function frame(){if(!run)return;x.fillStyle='rgba(5,7,13,0.08)';x.fillRect(0,0,W,H);
x.fillStyle='#00e676';x.font=fs+'px monospace';
for(var i=0;i<cols;i++){var t=ch[Math.floor(Math.random()*ch.length)];x.fillText(t,i*fs,y[i]*fs);
if(y[i]*fs>H&&Math.random()>0.975)y[i]=0;y[i]++;}requestAnimationFrame(frame);}frame();""",
        "network": """var n=0,p=[];reinit=function(){n=Math.min(90,Math.floor(W*H/26000/DPR));p=[];for(var i=0;i<n;i++)p.push(
{x:Math.random()*W,y:Math.random()*H,vx:(Math.random()-0.5)*0.5*DPR,vy:(Math.random()-0.5)*0.5*DPR});};reinit();
function frame(){if(!run)return;x.fillStyle='#070b12';x.fillRect(0,0,W,H);
for(var i=0;i<n;i++){var a=p[i];a.x+=a.vx;a.y+=a.vy;if(a.x<0||a.x>W)a.vx*=-1;if(a.y<0||a.y>H)a.vy*=-1;
for(var j=i+1;j<n;j++){var b=p[j],dx=a.x-b.x,dy=a.y-b.y,d=dx*dx+dy*dy,m=(140*DPR)*(140*DPR);
if(d<m){x.strokeStyle='rgba(69,137,255,'+(0.5*(1-d/m))+')';x.lineWidth=DPR;x.beginPath();x.moveTo(a.x,a.y);x.lineTo(b.x,b.y);x.stroke();}}
x.fillStyle='#78a9ff';x.beginPath();x.arc(a.x,a.y,1.6*DPR,0,7);x.fill();}requestAnimationFrame(frame);}frame();""",
        "starfield": """var n=400,s=[];reinit=function(){s=[];for(var i=0;i<n;i++)s.push({x:(Math.random()-0.5)*W,y:(Math.random()-0.5)*H,z:Math.random()*W||1});};reinit();
function frame(){if(!run)return;x.fillStyle='#04060a';x.fillRect(0,0,W,H);if(!W||!H){requestAnimationFrame(frame);return;}x.save();x.translate(W/2,H/2);
for(var i=0;i<n;i++){var o=s[i];o.z-=2.2*DPR;if(o.z<1){o.z=W;o.x=(Math.random()-0.5)*W;o.y=(Math.random()-0.5)*H;}
var k=W/o.z,sx=o.x*k,sy=o.y*k,r=(1-o.z/W)*2.2*DPR;x.fillStyle='rgba(200,225,255,'+(1-o.z/W)+')';
x.beginPath();x.arc(sx,sy,r,0,7);x.fill();}x.restore();requestAnimationFrame(frame);}frame();""",
        # ---- hacker-style wallpapers (team-colour aware via the page's --btn accent) ----
        # Terminal: a dark console of scrolling monospace commands in phosphor green with an accent prompt, a
        # blinking cursor and faint CRT scanlines (cached once). Lines shift up a few times a second.
        "terminal": """var acc='#0f62fe';try{var v=getComputedStyle(document.documentElement).getPropertyValue('--btn').trim();if(v)acc=v;}catch(e){}
var toks=['nmap -sV','GET /api/v1/users','curl -s','subfinder -d','openssl s_client','whoami','base64 -d','200 OK','token=','0x1f4a','export PATH','SELECT * FROM','ssh root@','cat /etc/hosts','sha256:','[+] found','WARN','done.','GET /.git/','Authorization:'];
var lines=[],fs=15,lh=22,maxL=0,tick=0,scan=null;
function mkline(){var s=(Math.random()<0.5?'$ ':'  ');var n=2+(Math.random()*4|0);for(var i=0;i<n;i++)s+=toks[(Math.random()*toks.length)|0]+' ';return s.slice(0,74);}
function mk(){var o=document.createElement('canvas');o.width=W;o.height=H;return o;}
reinit=function(){if(!W||!H)return;fs=15*DPR;lh=fs*1.5;maxL=Math.floor(H/lh)+1;lines=[];for(var i=0;i<maxL;i++)lines.push(mkline());
scan=mk();var s=scan.getContext('2d');s.fillStyle='rgba(0,0,0,0.20)';for(var y=0;y<H;y+=3*DPR)s.fillRect(0,y,W,1.2*DPR);};reinit();
function frame(){if(!run)return;tick++;x.fillStyle='#05070d';x.fillRect(0,0,W,H);x.font=fs+'px monospace';x.textBaseline='top';
for(var i=0;i<lines.length;i++){var ln=lines[i];x.fillStyle=(ln.charAt(0)==='$')?acc:'rgba(0,230,118,0.70)';x.fillText(ln,12*DPR,i*lh);}
var last=lines.length-1;if(Math.floor(tick/15)%2===0){var cw=x.measureText(lines[last]).width;x.fillStyle=acc;x.fillRect(14*DPR+cw,last*lh,fs*0.55,fs);}
if(scan)x.drawImage(scan,0,0);if(tick%16===0){lines.shift();lines.push(mkline());}requestAnimationFrame(frame);}frame();""",
        # Circuit board: orthogonal PCB traces and pads drawn once into an offscreen layer, with glowing data
        # pulses travelling along the traces in the team colour.
        "circuit": """var acc='#0f62fe';try{var v=getComputedStyle(document.documentElement).getPropertyValue('--btn').trim();if(v)acc=v;}catch(e){}
function rgb(h){h=h.replace('#','');if(h.length===3)h=h.split('').map(function(c){return c+c;}).join('');var n=parseInt(h,16);return [(n>>16)&255,(n>>8)&255,n&255];}
var A=rgb(acc);function ac(a){return 'rgba('+A[0]+','+A[1]+','+A[2]+','+a+')';}
var base=null,paths=[],pulses=[];
function mk(){var o=document.createElement('canvas');o.width=W;o.height=H;return o;}
reinit=function(){if(!W||!H)return;base=mk();var b=base.getContext('2d');var g=b.createLinearGradient(0,0,0,H);g.addColorStop(0,'#071018');g.addColorStop(1,'#040a0f');b.fillStyle=g;b.fillRect(0,0,W,H);
var grid=38*DPR,cols=Math.max(2,Math.floor(W/grid)),rows=Math.max(2,Math.floor(H/grid));paths=[];b.lineWidth=1.3*DPR;b.strokeStyle='rgba(70,130,150,0.18)';b.lineCap='round';
var count=Math.min(70,Math.floor(cols*rows/5));for(var i=0;i<count;i++){var pts=[{x:(Math.random()*cols|0)*grid,y:(Math.random()*rows|0)*grid}];var steps=2+(Math.random()*4|0);
for(var s=0;s<steps;s++){var p=pts[pts.length-1],horiz=Math.random()<0.5,len=(1+(Math.random()*3|0))*grid*(Math.random()<0.5?1:-1);pts.push({x:p.x+(horiz?len:0),y:p.y+(horiz?0:len)});}
b.beginPath();b.moveTo(pts[0].x,pts[0].y);for(var s2=1;s2<pts.length;s2++)b.lineTo(pts[s2].x,pts[s2].y);b.stroke();
b.fillStyle='rgba(70,130,150,0.32)';for(var s3=0;s3<pts.length;s3++){b.beginPath();b.arc(pts[s3].x,pts[s3].y,2.2*DPR,0,7);b.fill();}paths.push(pts);}
pulses=[];for(var i2=0;i2<Math.min(24,paths.length);i2++)pulses.push({p:(Math.random()*paths.length)|0,t:Math.random(),sp:0.005+Math.random()*0.006});};reinit();
function at(pts,t){var tot=pts.length-1,f=t*tot,i=Math.min(tot-1,f|0),fr=f-i,a=pts[i],b2=pts[i+1];return {x:a.x+(b2.x-a.x)*fr,y:a.y+(b2.y-a.y)*fr};}
function frame(){if(!run)return;if(!base){requestAnimationFrame(frame);return;}x.drawImage(base,0,0);
for(var i=0;i<pulses.length;i++){var pu=pulses[i],pts=paths[pu.p];if(!pts){pu.p=(Math.random()*paths.length)|0;continue;}var pos=at(pts,pu.t);
var g=x.createRadialGradient(pos.x,pos.y,0,pos.x,pos.y,8*DPR);g.addColorStop(0,ac(0.85));g.addColorStop(1,ac(0));x.fillStyle=g;x.beginPath();x.arc(pos.x,pos.y,8*DPR,0,7);x.fill();
x.fillStyle=ac(1);x.beginPath();x.arc(pos.x,pos.y,1.7*DPR,0,7);x.fill();pu.t+=pu.sp;if(pu.t>=1){pu.t=0;pu.p=(Math.random()*paths.length)|0;}}
requestAnimationFrame(frame);}frame();""",
        # CRT glitch: a big faint WYRM wordmark behind cached scanlines, with occasional RGB-split slice glitches
        # and a rare flicker — a broken-monitor hacker vibe. Static layers are cached; frames stay cheap.
        "glitch": """var acc='#0f62fe';try{var v=getComputedStyle(document.documentElement).getPropertyValue('--btn').trim();if(v)acc=v;}catch(e){}
function rgb(h){h=h.replace('#','');if(h.length===3)h=h.split('').map(function(c){return c+c;}).join('');var n=parseInt(h,16);return [(n>>16)&255,(n>>8)&255,n&255];}
var A=rgb(acc);function ac(a){return 'rgba('+A[0]+','+A[1]+','+A[2]+','+a+')';}
var base=null,scan=null,t=0;
function mk(){var o=document.createElement('canvas');o.width=W;o.height=H;return o;}
function build(){base=mk();var b=base.getContext('2d');var g=b.createLinearGradient(0,0,0,H);g.addColorStop(0,'#0a0f14');g.addColorStop(1,'#05080c');b.fillStyle=g;b.fillRect(0,0,W,H);
var fs=Math.min(W*0.26,H*0.4);b.font='700 '+fs+'px "IBM Plex Sans",monospace';b.textAlign='center';b.textBaseline='middle';
b.fillStyle=ac(0.12);b.fillText('WYRM',W/2,H/2);b.strokeStyle=ac(0.24);b.lineWidth=1.5*DPR;b.strokeText('WYRM',W/2,H/2);
scan=mk();var s=scan.getContext('2d');s.fillStyle='rgba(0,0,0,0.22)';for(var y=0;y<H;y+=3*DPR)s.fillRect(0,y,W,1.3*DPR);}
reinit=function(){if(!W||!H)return;build();};reinit();if(document.fonts&&document.fonts.ready)document.fonts.ready.then(function(){reinit();});
function frame(){if(!run)return;if(!base){requestAnimationFrame(frame);return;}t++;x.drawImage(base,0,0);
if(Math.random()<0.28){var n=1+(Math.random()*3|0);for(var i=0;i<n;i++){var sy=(Math.random()*H)|0,sh=(4+Math.random()*32)*DPR,off=(Math.random()-0.5)*44*DPR;
x.globalAlpha=0.5;x.drawImage(base,0,sy,W,sh,off,sy,W,sh);x.globalAlpha=1;x.fillStyle=ac(0.08);x.fillRect(0,sy,W,sh);}}
x.drawImage(scan,0,0);if(Math.random()<0.06){x.fillStyle='rgba(255,255,255,0.03)';x.fillRect(0,0,W,H);}requestAnimationFrame(frame);}frame();""",
        # ---- live weather scenes (auto-picked from the current conditions) ----
        "clear-day": """var t=0;function frame(){if(!run)return;t+=0.003;var g=x.createLinearGradient(0,0,0,H);g.addColorStop(0,'#2b6cb0');g.addColorStop(1,'#a7cce8');x.fillStyle=g;x.fillRect(0,0,W,H);
var sx=W*0.78,sy=H*0.22,r=60*DPR;var gg=x.createRadialGradient(sx,sy,0,sx,sy,r*3.2);gg.addColorStop(0,'rgba(255,246,190,0.95)');gg.addColorStop(0.3,'rgba(255,224,130,0.55)');gg.addColorStop(1,'rgba(255,224,130,0)');x.fillStyle=gg;x.beginPath();x.arc(sx,sy,r*3.2,0,7);x.fill();
x.fillStyle='#fff7cc';x.beginPath();x.arc(sx,sy,r,0,7);x.fill();
for(var i=0;i<3;i++){var sp=W+520*DPR,cx=((t*(30+i*12)*DPR+i*sp/3)%sp)-260*DPR;cloud(cx,H*(0.2+0.14*i),0.8+i*0.25,0.9,246,i+1);}requestAnimationFrame(frame);}frame();""",
        "clear-night": """var st=[];reinit=function(){st=[];for(var i=0;i<170;i++)st.push({x:Math.random()*W,y:Math.random()*H*0.85,r:Math.random()*1.5*DPR,p:Math.random()*6});};reinit();
var t=0;function frame(){if(!run)return;t+=0.02;var g=x.createLinearGradient(0,0,0,H);g.addColorStop(0,'#020617');g.addColorStop(1,'#0b1b3a');x.fillStyle=g;x.fillRect(0,0,W,H);
var mx=W*0.8,my=H*0.2,r=46*DPR;var gg=x.createRadialGradient(mx,my,0,mx,my,r*2.6);gg.addColorStop(0,'rgba(232,240,255,0.5)');gg.addColorStop(1,'rgba(232,240,255,0)');x.fillStyle=gg;x.beginPath();x.arc(mx,my,r*2.6,0,7);x.fill();
x.fillStyle='#eef3ff';x.beginPath();x.arc(mx,my,r,0,7);x.fill();
for(var i=0;i<st.length;i++){var s=st[i];x.fillStyle='rgba(255,255,255,'+(0.35+0.6*Math.abs(Math.sin(t+s.p)))+')';x.beginPath();x.arc(s.x,s.y,s.r,0,7);x.fill();}requestAnimationFrame(frame);}frame();""",
        "clouds": """var t=0;var layers=[{n:4,y:0.12,s:1.9,sp:0.7,br:170,a:0.75},{n:4,y:0.3,s:1.5,sp:1.2,br:205,a:0.85},{n:3,y:0.5,s:1.15,sp:2,br:240,a:0.95}];
function frame(){if(!run)return;t+=1;skyGrad('#5b6b7e','#a9b4c0');
var sgx=W*0.72,sgy=H*0.26,gg=x.createRadialGradient(sgx,sgy,0,sgx,sgy,H*0.5);gg.addColorStop(0,'rgba(255,248,224,0.22)');gg.addColorStop(1,'rgba(255,248,224,0)');x.fillStyle=gg;x.fillRect(0,0,W,H);
for(var L=0;L<layers.length;L++){var ly=layers[L],m=420*ly.s*DPR,span=W+m;for(var i=0;i<ly.n;i++){var cx=((t*ly.sp*0.1*DPR+i*span/ly.n+L*170*DPR)%span)-m/2;cloud(cx,H*ly.y+((i*37+L*11)%3)*14*DPR,ly.s,ly.a,ly.br,L*10+i+1);}}
vignette(0.32);requestAnimationFrame(frame);}frame();""",
        "rain": """var far=[],near=[],rip=[],t=0;function rinit(){far=[];near=[];var nf=Math.floor(W*H/9000);for(var i=0;i<nf;i++)far.push({x:Math.random()*W,y:Math.random()*H,l:(10+Math.random()*10)*DPR,s:(9+Math.random()*5)*DPR});var nn=Math.floor(W*H/22000);for(var i=0;i<nn;i++)near.push({x:Math.random()*W,y:Math.random()*H,l:(18+Math.random()*18)*DPR,s:(16+Math.random()*10)*DPR});}reinit=rinit;rinit();
function frame(){if(!run)return;t+=1;skyGrad('#2a333f','#55616f');
for(var i=0;i<5;i++){var m=840*DPR,sp=W+m,cx=((t*0.15*DPR+i*sp/5)%sp)-m/2;cloud(cx,H*0.08+(i%2)*22*DPR,1.9,0.8,125,i+21);}
x.strokeStyle='rgba(170,190,214,0.3)';x.lineWidth=1*DPR;x.beginPath();for(var i=0;i<far.length;i++){var d=far[i];x.moveTo(d.x,d.y);x.lineTo(d.x-1.2*DPR,d.y+d.l);d.y+=d.s;d.x-=0.5*DPR;if(d.y>H){d.y=-d.l;d.x=Math.random()*W;}}x.stroke();
x.strokeStyle='rgba(200,218,238,0.55)';x.lineWidth=1.8*DPR;x.beginPath();for(var i=0;i<near.length;i++){var d=near[i];x.moveTo(d.x,d.y);x.lineTo(d.x-3*DPR,d.y+d.l);d.y+=d.s;d.x-=1.4*DPR;if(d.y>H){d.y=-d.l;d.x=Math.random()*W;if(Math.random()>0.6)rip.push({x:d.x,y:H-Math.random()*H*0.05,r:1,a:0.5});}}x.stroke();
for(var i=rip.length-1;i>=0;i--){var p=rip[i];x.strokeStyle='rgba(200,218,238,'+p.a+')';x.lineWidth=1*DPR;x.beginPath();x.ellipse(p.x,p.y,p.r*6*DPR,p.r*2*DPR,0,0,7);x.stroke();p.r+=0.5;p.a-=0.03;if(p.a<=0)rip.splice(i,1);}
vignette(0.4);requestAnimationFrame(frame);}frame();""",
        "storm": """var drops=[];function sinit(){drops=[];var n=Math.floor(W*H/8000);for(var i=0;i<n;i++)drops.push({x:Math.random()*W,y:Math.random()*H,l:(16+Math.random()*18)*DPR,s:(18+Math.random()*12)*DPR});}reinit=sinit;sinit();var flash=0,bolt=null,t=0;
function makeBolt(){var bx=W*(0.2+Math.random()*0.6),seg=[{x:bx,y:0}],y=0;while(y<H*0.72){y+=H*(0.04+Math.random()*0.06);bx+=(Math.random()-0.5)*80*DPR;seg.push({x:bx,y:y});}return seg;}
function frame(){if(!run)return;t+=1;skyGrad('#161c25','#2b333f');
for(var i=0;i<5;i++){var m=840*DPR,sp=W+m,cx=((t*0.18*DPR+i*sp/5)%sp)-m/2;cloud(cx,H*0.06+(i%2)*20*DPR,2,0.85,85,i+31);}
if(flash>0){x.fillStyle='rgba(224,232,255,'+(flash*0.55)+')';x.fillRect(0,0,W,H);flash-=0.06;}else if(Math.random()>0.992){flash=1;bolt=makeBolt();setTimeout(function(){bolt=null;},160);}
if(bolt){x.strokeStyle='rgba(235,242,255,0.95)';x.lineWidth=2.4*DPR;x.shadowColor='rgba(180,200,255,0.9)';x.shadowBlur=18*DPR;x.beginPath();x.moveTo(bolt[0].x,bolt[0].y);for(var i=1;i<bolt.length;i++)x.lineTo(bolt[i].x,bolt[i].y);x.stroke();x.shadowBlur=0;}
x.strokeStyle='rgba(205,220,240,0.6)';x.lineWidth=2*DPR;x.beginPath();for(var i=0;i<drops.length;i++){var d=drops[i];x.moveTo(d.x,d.y);x.lineTo(d.x-4*DPR,d.y+d.l);d.y+=d.s;d.x-=2*DPR;if(d.y>H){d.y=-d.l;d.x=Math.random()*W;}}x.stroke();
vignette(0.45);requestAnimationFrame(frame);}frame();""",
        "snow": """var L=[];function finit(){L=[[],[],[]];var cfg=[{d:28000,r:1.2,sw:0.4,sp:0.5,a:0.5},{d:18000,r:2.4,sw:0.8,sp:0.9,a:0.75},{d:10000,r:4.5,sw:1.4,sp:1.5,a:0.95}];for(var l=0;l<3;l++){var n=Math.floor(W*H/cfg[l].d);for(var i=0;i<n;i++)L[l].push({x:Math.random()*W,y:Math.random()*H,p:Math.random()*6.28,cfg:cfg[l]});}}reinit=finit;finit();var t=0;
function frame(){if(!run)return;t+=0.01;skyGrad('#515d6d','#97a3b2');
var ag=x.createLinearGradient(0,H*0.82,0,H);ag.addColorStop(0,'rgba(255,255,255,0)');ag.addColorStop(1,'rgba(255,255,255,0.32)');x.fillStyle=ag;x.fillRect(0,H*0.82,W,H*0.18);
for(var l=0;l<3;l++){var arr=L[l];for(var i=0;i<arr.length;i++){var f=arr[i],cf=f.cfg,rr=cf.r*DPR*(l===2?1.6:1.2),fx=f.x+Math.sin(t*2+f.p)*cf.sw*8*DPR;var g=x.createRadialGradient(fx,f.y,0,fx,f.y,rr);g.addColorStop(0,'rgba(255,255,255,'+cf.a+')');g.addColorStop(1,'rgba(255,255,255,0)');x.fillStyle=g;x.beginPath();x.arc(fx,f.y,rr,0,7);x.fill();f.y+=cf.sp*DPR;f.x-=0.2*DPR;if(f.y>H){f.y=-rr;f.x=Math.random()*W;}}}
vignette(0.3);requestAnimationFrame(frame);}frame();""",
        "fog": """var t=0;function frame(){if(!run)return;t+=0.0015;skyGrad('#6b7280','#b2b8c0');
for(var i=0;i<6;i++){var y=H*(0.1+0.15*i),off=((t*(40+i*14)*DPR)%(W*2.2))-W*0.6,h=(60+i*14)*DPR;var g=x.createLinearGradient(off,0,off+W*1.1,0);g.addColorStop(0,'rgba(226,230,236,0)');g.addColorStop(0.5,'rgba(226,230,236,'+(0.22+0.04*i)+')');g.addColorStop(1,'rgba(226,230,236,0)');x.fillStyle=g;x.fillRect(0,y-h/2,W,h);}
x.fillStyle='rgba(210,214,220,0.18)';x.fillRect(0,0,W,H);vignette(0.25);requestAnimationFrame(frame);}frame();""",
        # dynamic clear sky: colours + sun/moon shift with the local time of day (dawn -> day -> sunset -> night)
        "sky": """function lerp(a,b,f){return [a[0]+(b[0]-a[0])*f,a[1]+(b[1]-a[1])*f,a[2]+(b[2]-a[2])*f];}
function rgb(c){return 'rgb('+(c[0]|0)+','+(c[1]|0)+','+(c[2]|0)+')';}
var K=[[0,[6,10,30],[12,20,50]],[5,[26,28,66],[70,56,96]],[6.5,[250,170,120],[130,130,185]],[9,[60,130,200],[165,205,236]],[13,[42,112,192],[150,196,230]],[17,[72,122,190],[200,202,212]],[18.5,[240,140,90],[110,92,150]],[20,[32,32,74],[64,44,86]],[22,[9,13,36],[18,26,58]],[24,[6,10,30],[12,20,50]]];
function skf(h){for(var i=0;i<K.length-1;i++){if(h>=K[i][0]&&h<=K[i+1][0]){var a=K[i],b=K[i+1],f=(h-a[0])/(b[0]-a[0]);return {top:lerp(a[1],b[1],f),bot:lerp(a[2],b[2],f)};}}return {top:K[0][1],bot:K[0][2]};}
var stars=[];reinit=function(){stars=[];for(var i=0;i<180;i++)stars.push({x:Math.random()*W,y:Math.random()*H*0.8,r:Math.random()*1.4*DPR,p:Math.random()*6});};reinit();var tt=0;
function frame(){if(!run)return;tt+=0.02;var d=new Date();var h=d.getHours()+d.getMinutes()/60;
var sc=skf(h);var g=x.createLinearGradient(0,0,0,H);g.addColorStop(0,rgb(sc.top));g.addColorStop(1,rgb(sc.bot));x.fillStyle=g;x.fillRect(0,0,W,H);
var dayF=(h>6&&h<18.5)?Math.sin((h-6)/12.5*Math.PI):0;
document.body.classList.toggle('bg-daylight',dayF>0.3);
if(dayF>0){var br=x.createLinearGradient(0,0,0,H);br.addColorStop(0,'rgba(150,200,245,'+(0.16*dayF)+')');br.addColorStop(0.55,'rgba(205,230,250,'+(0.20*dayF)+')');br.addColorStop(1,'rgba(255,250,235,'+(0.12*dayF)+')');x.fillStyle=br;x.fillRect(0,0,W,H);}
var hz=x.createLinearGradient(0,H*0.5,0,H);hz.addColorStop(0,'rgba(255,255,255,0)');hz.addColorStop(1,'rgba(255,255,255,'+(0.09+0.22*dayF)+')');x.fillStyle=hz;x.fillRect(0,H*0.5,W,H*0.5);
if(dayF>0.02){var sx=W*(0.12+0.76*(h-6)/12.5),sy=H*(0.82-0.64*dayF),r=56*DPR;
var bl=x.createRadialGradient(sx,sy,r*0.8,sx,sy,H*0.9);bl.addColorStop(0,'rgba(255,246,220,'+(0.48*dayF)+')');bl.addColorStop(1,'rgba(255,244,214,0)');x.fillStyle=bl;x.fillRect(0,0,W,H);
var gg=x.createRadialGradient(sx,sy,0,sx,sy,r*3.6);gg.addColorStop(0,'rgba(255,247,196,'+(0.6+0.4*dayF)+')');gg.addColorStop(0.3,'rgba(255,222,128,'+(0.4*dayF)+')');gg.addColorStop(1,'rgba(255,222,128,0)');x.fillStyle=gg;x.beginPath();x.arc(sx,sy,r*3.6,0,7);x.fill();var rr=r*(0.7+0.3*dayF),dk=x.createRadialGradient(sx,sy,0,sx,sy,rr);dk.addColorStop(0,'rgba(255,252,236,1)');dk.addColorStop(0.75,'rgba(255,248,220,'+(0.8+0.2*dayF)+')');dk.addColorStop(1,'rgba(255,240,200,0)');x.fillStyle=dk;x.beginPath();x.arc(sx,sy,rr,0,7);x.fill();}
else{var al=h<6?(6-h)/6:(h-18.5)/5.5;al=Math.max(0,Math.min(1,al));for(var i=0;i<stars.length;i++){var s=stars[i];x.fillStyle='rgba(255,255,255,'+(al*(0.3+0.6*Math.abs(Math.sin(tt+s.p))))+')';x.beginPath();x.arc(s.x,s.y,s.r,0,7);x.fill();}var mx=W*0.8,my=H*0.2,r=44*DPR;var mg=x.createRadialGradient(mx,my,0,mx,my,r*2.8);mg.addColorStop(0,'rgba(232,240,255,'+(0.55*al)+')');mg.addColorStop(1,'rgba(232,240,255,0)');x.fillStyle=mg;x.beginPath();x.arc(mx,my,r*2.8,0,7);x.fill();x.fillStyle='rgba(240,244,255,'+al+')';x.beginPath();x.arc(mx,my,r,0,7);x.fill();}
var cbr=(150+95*dayF)|0;for(var i=0;i<3;i++){var m=520*DPR,sp=W+m,cx=((tt*0.9*DPR+i*sp/3)%sp)-m/2;cloud(cx,H*(0.22+0.13*i),0.8+i*0.25,0.35+0.55*dayF,cbr,i+41);}
vignette(0.22);requestAnimationFrame(frame);}frame();""",
    }
    return common + scenes.get(scene, scenes["aurora"]) + "})();"


def weather_scene(code, is_day: bool = True) -> str:
    """Map a WMO weather code (Open-Meteo) to a live background scene name."""
    if code is None or code < 0:
        return "sky"
    if code in (0, 1):
        return "sky"   # one dynamic sky that shifts with the local time (dawn → day → sunset → night)
    if code in (2, 3):
        return "clouds"
    if code in (45, 48):
        return "fog"
    if code in (95, 96, 99):
        return "storm"
    if code in (71, 73, 75, 77, 85, 86):
        return "snow"
    if 51 <= code <= 67 or 80 <= code <= 82:
        return "rain"
    return "clouds"


BG_ROTATE_MS = 30 * 60 * 1000  # how often the wallpaper changes; set by the window from the user's choice
# choices offered in Customize → "Change every" (minutes, label)
BG_INTERVALS = [(5, "5 min"), (15, "15 min"), (30, "30 min"), (60, "1 hour"), (360, "6 hours"), (1440, "Daily")]
BG_INTERVAL_LABEL = dict(BG_INTERVALS)
# start-page background colors the user can pick in "Customize" (key, label, CSS background-image)
BG_COLORS = [
    ("midnight", "Midnight", "linear-gradient(135deg,#0b1020,#1c2541)"),
    ("wyrm", "Wyrm blue", "linear-gradient(135deg,#001141,#0f62fe)"),
    ("teal", "Deep teal", "linear-gradient(135deg,#04211f,#007d79)"),
    ("forest", "Forest", "linear-gradient(135deg,#071908,#198038)"),
    ("purple", "Violet", "linear-gradient(135deg,#1c0f30,#6929c4)"),
    ("crimson", "Crimson", "linear-gradient(135deg,#2d0709,#a2191f)"),
    ("sunset", "Sunset", "linear-gradient(135deg,#3e1a00,#d4500f)"),
    ("graphite", "Graphite", "linear-gradient(135deg,#121212,#3d3d3d)"),
]
# richer multi-colour gradients (a separate "Gradients" section in Customize), applied the same way as colours
BG_GRADIENTS = [
    ("g-aurora", "Aurora", "linear-gradient(135deg,#00c3ff,#7a5fff 50%,#ff4ecd)"),
    ("g-sunset", "Sunset", "linear-gradient(135deg,#ff512f,#dd2476)"),
    ("g-ocean", "Ocean", "linear-gradient(135deg,#2193b0,#6dd5ed)"),
    ("g-ember", "Ember", "linear-gradient(135deg,#f12711,#f5af19)"),
    ("g-emerald", "Emerald", "linear-gradient(135deg,#11998e,#38ef7d)"),
    ("g-berry", "Berry", "linear-gradient(135deg,#5f0a87,#a4508b 55%,#ff6a88)"),
    ("g-twilight", "Twilight", "linear-gradient(135deg,#0f2027,#203a43 50%,#2c5364)"),
    ("g-mesh", "Mesh", "radial-gradient(at 18% 22%,#7a5fff,transparent 50%),"
                       "radial-gradient(at 82% 28%,#ff4ecd,transparent 50%),"
                       "radial-gradient(at 50% 85%,#00c3ff,transparent 55%),#111225"),
]
BG_COLOR_CSS = {k: css for k, _, css in BG_COLORS + BG_GRADIENTS}

from . import engines
from . import years as _years

THEME = "dark"  # set by the window; internal pages follow the browser theme
MODE = "blue"   # "blue" (defensive) keeps the blue accent; "red" (offensive) swaps it to red

# per-mode accent override, injected after the base CSS so it recolors the internal pages
MODE_CSS = {
    "blue": "",
    "red": (":root{--btn:#da1e28;--btn-hover:#ba1b23;--link:#da1e28;--focus:#da1e28}"
            ":root[data-theme=dark]{--link:#ff8389;--focus:#fa4d56;--btn:#da1e28;--btn-hover:#ba1b23}"),
}

FONTS = "".join(
    f"@font-face{{font-family:'{fam}';src:url('wyrm://assets/fonts/{file}') format('truetype');font-weight:{w}}}"
    for fam, file, w in (("IBM Plex Sans", "IBMPlexSans-Light.ttf", 300), ("IBM Plex Sans", "IBMPlexSans-Regular.ttf", 400),
                         ("IBM Plex Sans", "IBMPlexSans-SemiBold.ttf", 600), ("IBM Plex Mono", "IBMPlexMono-Regular.ttf", 400)))

CSS = FONTS + """
:root{--bg:#ffffff;--layer:#f4f4f4;--layer2:#e0e0e0;--hover:#e8e8e8;--field:#f4f4f4;--fg:#161616;--muted:#525252;
      --helper:#6f6f6f;--line:#e0e0e0;--strong:#8d8d8d;--btn:#0f62fe;--btn-hover:#0353e9;--link:#0f62fe;--focus:#0f62fe;
      --error:#da1e28;--ok-bg:#a7f0ba;--ok-fg:#0e6027}
:root[data-theme=dark]{--bg:#161616;--layer:#262626;--layer2:#393939;--hover:#333333;--field:#262626;--fg:#f4f4f4;
      --muted:#c6c6c6;--helper:#a8a8a8;--line:#393939;--strong:#6f6f6f;--link:#78a9ff;--focus:#ffffff;--error:#fa4d56;
      --ok-bg:#044317;--ok-fg:#6fdc8c}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--fg);font:400 14px/1.43 'IBM Plex Sans','Helvetica Neue',Arial,sans-serif;
     letter-spacing:.16px;-webkit-font-smoothing:antialiased}
@keyframes wyrmIn{from{opacity:0;transform:translateY(6px)}to{opacity:1;transform:none}}
main{max-width:1056px;margin:0 auto;padding:48px 32px 80px;animation:wyrmIn .2s cubic-bezier(.2,.7,.2,1) both}
a{color:var(--link);text-decoration:none} a:hover{text-decoration:underline}
a:focus-visible,button:focus-visible,input:focus-visible{outline:2px solid var(--focus);outline-offset:-2px}
code,kbd,.mono{font-family:'IBM Plex Mono',Menlo,Consolas,monospace;font-size:12px;letter-spacing:.32px}
form{display:flex;gap:0}
input[type=text]{flex:1;font:inherit;height:48px;padding:0 16px;border:0;border-bottom:1px solid var(--strong);border-radius:3px 3px 0 0;
                 background:var(--field);color:var(--fg);outline:none}
input[type=text]:focus{outline:2px solid var(--focus);outline-offset:-2px}
input::placeholder{color:var(--helper)}
button{font:inherit;height:48px;padding:0 64px 0 16px;border:0;border-radius:3px;background:var(--btn);color:#fff;cursor:pointer;text-align:left}
button:hover{background:var(--btn-hover)}
/* search boxes on the Papers / Security pages: Search label centered (typed text stays left-aligned) */
.qform button{padding:0 32px;text-align:center}
.chips{display:flex;flex-wrap:wrap;gap:8px;margin:16px 0 0;align-items:center}
.chip{font-size:12px;padding:2px 10px;border-radius:12px;background:var(--layer2);color:var(--fg)}
.chip:hover{background:var(--hover);text-decoration:none}
.card{background:var(--layer);padding:16px;margin:0 0 1px}
.card:hover{background:var(--hover)}
.card h3{margin:0 0 4px;font-size:16px;font-weight:400;line-height:1.5}
.meta{color:var(--muted);font-size:12px;letter-spacing:.32px}
.tldr{margin:8px 0 0;font-size:14px} .tldr b{font-size:12px;font-weight:600;color:var(--muted)}
.abs{margin:6px 0 0;font-size:13px;color:var(--muted);display:-webkit-box;-webkit-line-clamp:3;-webkit-box-orient:vertical;overflow:hidden}
.tag{font-size:12px;padding:1px 8px;border-radius:12px;margin-left:8px;vertical-align:2px;background:var(--ok-bg);color:var(--ok-fg)}
.src{font-size:12px;color:var(--muted);background:var(--layer2);border-radius:12px;padding:0 8px;margin-left:4px}
.links{margin-top:8px;font-size:14px;display:flex;gap:24px}
.err{color:var(--error);font-size:12px}
section h2{font-size:14px;font-weight:600;color:var(--fg);margin:48px 0 16px}
h1{font-weight:300}
"""


def _open(title: str, extra_css: str = "") -> str:
    return (f"<!doctype html><html data-theme='{THEME}'><head><meta charset='utf-8'><title>{escape(title)}</title>"
            f"<meta name='viewport' content='width=device-width,initial-scale=1'>"
            f"<style>{CSS}{MODE_CSS.get(MODE, '')}{extra_css}</style></head>")


def _page(title: str, body: str, extra_css: str = "", main_class: str = "") -> str:
    return _open(title, extra_css) + f"<body><main class='{main_class}'>{body}</main></body></html>"


# ====================================================================== start page
HOME_CSS = """
main.home{max-width:760px;padding-top:7vh;text-align:center}
.logo{width:72px;height:72px;margin:0 auto 18px;display:block}
.wordmark{font-size:26px;font-weight:300;letter-spacing:.3px;margin:0}
.wordmark b{font-weight:600}
.tagline{font-size:14px;color:var(--muted);margin:6px 0 30px}
.modeline{font-size:13px;color:var(--muted);margin:6px 0 20px}
.modeline b{color:var(--btn);font-weight:600;letter-spacing:.3px}
.modeline.red b{color:#da1e28}
.infobar{display:flex;flex-wrap:wrap;align-items:center;justify-content:center;gap:10px 22px;margin:0 0 26px}
.infobar .blk{display:flex;align-items:baseline;gap:8px;color:var(--fg)}
.infobar .clock{font-size:26px;font-weight:300;font-variant-numeric:tabular-nums;letter-spacing:.5px}
.infobar .date{font-size:13px;color:var(--muted)}
.infobar .sep{width:1px;height:26px;background:var(--line)}
.infobar .wx{display:flex;align-items:center;gap:10px;font-size:13px;color:var(--fg);text-align:left;
  padding:6px 14px 6px 10px;border-radius:8px;background:var(--layer);border:1px solid var(--line)}
.infobar .wx .wxicon{font-size:24px;line-height:1}
.infobar .wx .wxbig{display:inline-flex;align-items:center}
.infobar .wx .temp{font-size:30px;font-weight:300;line-height:1;letter-spacing:-.5px;font-variant-numeric:tabular-nums}
.infobar .wx .wxside{display:flex;flex-direction:column;justify-content:center;align-items:flex-start;gap:1px;line-height:1.35;
  white-space:nowrap}
.infobar .wx .wxline{display:inline-flex;align-items:center;gap:5px}
.infobar .wx .dot{color:var(--muted)}
.infobar .wx .feels{color:var(--muted)}
.infobar .wx .wxmeta{display:inline-flex;align-items:center;gap:5px;color:var(--muted);font-size:12px;
  font-variant-numeric:tabular-nums}
.infobar .wx .lh{display:inline-flex;align-items:center;gap:5px}
.infobar .wx .range{position:relative;display:inline-block;width:48px;height:3px;border-radius:2px;
  background:linear-gradient(90deg,#5ac8fa,#a3d977 45%,#ffcc00 75%,#ff9500)}
.infobar .wx .range i{position:absolute;top:50%;width:7px;height:7px;margin:-3.5px 0 0 -3.5px;border-radius:50%;
  background:#fff;box-shadow:0 0 0 1.5px var(--layer),0 1px 2px rgba(0,0,0,.35)}
.infobar .wx .loc{color:var(--fg);font-size:13px;font-weight:600;text-decoration:none;cursor:pointer}
.infobar .wx .loc:hover{text-decoration:underline}
.infobar .wx .loc .here{display:inline-block;transform:rotate(-45deg);font-size:10px;margin-right:5px;opacity:.85}
.infobar .wx .loc .approx{margin-right:4px;opacity:.75}
.infobar .wx.wxskel{display:inline-flex;align-items:center;gap:10px;min-height:32px}
.infobar .wx.wxskel .skw{display:inline-block;height:13px;border-radius:7px;
    background:linear-gradient(90deg,rgba(128,128,128,.18) 25%,rgba(128,128,128,.34) 37%,rgba(128,128,128,.18) 63%);
    background-size:400% 100%;animation:wxshimmer 1.3s ease-in-out infinite}
body.hasbg .infobar .wx.wxskel .skw{background:linear-gradient(90deg,rgba(255,255,255,.25) 25%,rgba(255,255,255,.5) 37%,rgba(255,255,255,.25) 63%);background-size:400% 100%}
@keyframes wxshimmer{0%{background-position:100% 0}100%{background-position:0 0}}
body.hasbg .infobar .clock{color:#fff;text-shadow:0 1px 3px rgba(0,0,0,.5)}
body.hasbg .infobar .date{color:rgba(255,255,255,.85);text-shadow:0 1px 3px rgba(0,0,0,.5)}
body.hasbg .infobar .wx{color:#fff;background:rgba(255,255,255,.13);border-color:rgba(255,255,255,.22);
  -webkit-backdrop-filter:blur(18px) saturate(150%);backdrop-filter:blur(18px) saturate(150%);
  box-shadow:0 4px 16px rgba(0,0,0,.16);text-shadow:0 1px 2px rgba(0,0,0,.3)}
body.hasbg .infobar .wx .wxmeta,body.hasbg .infobar .wx .feels,body.hasbg .infobar .wx .dot{color:rgba(255,255,255,.82)}
body.hasbg .infobar .wx .loc{color:#fff}
body.hasbg .infobar .wx .range i{box-shadow:0 0 0 1.5px rgba(0,0,0,.25),0 1px 2px rgba(0,0,0,.35)}
form.big{max-width:620px;margin:0 auto;position:relative;display:block}
.big input{width:100%;height:46px;font-size:15px;padding:0 112px 0 48px;text-align:left;
  border:1px solid var(--border);border-radius:8px;background:var(--field);color:var(--fg);transition:border-color .15s}
.big input:focus{outline:none;border:2px solid var(--focus)}
.big input::placeholder{color:var(--helper)}
.big .mag{position:absolute;left:18px;top:0;height:46px;display:flex;align-items:center;color:var(--muted);z-index:1}
.big button{position:absolute;right:0;top:0;height:46px;width:96px;padding:0;text-align:center;border-radius:0 8px 8px 0}
.ex{display:flex;flex-wrap:wrap;gap:8px;justify-content:center;margin:16px 0 0}
.ex a{font-family:'IBM Plex Mono',monospace;font-size:12px;padding:5px 12px;border-radius:16px;background:var(--layer);color:var(--fg)}
.ex a:hover{background:var(--hover);text-decoration:none}
.ex .lbl{color:var(--helper);align-self:center;font-size:12px}
.status{display:flex;flex-wrap:wrap;gap:8px;justify-content:center;margin:26px 0 0}
.pill{font-size:12px;padding:4px 12px;border-radius:16px;background:var(--layer);color:var(--muted);display:inline-flex;gap:6px;align-items:center}
.pill b{color:var(--fg);font-weight:600}
.pill .dot{width:7px;height:7px;border-radius:50%;background:#42be65}
.pill.eng{background:transparent;border:1px solid var(--btn);color:var(--fg)}
.grid{display:grid;grid-template-columns:repeat(3,1fr);gap:14px;margin:40px 0 0;text-align:left}
.tile{display:block;padding:20px 18px;background:var(--layer);color:var(--fg);border:1px solid var(--line);
  border-radius:6px;border-top:2px solid transparent;transition:border-color .14s,background .14s}
.tile:hover{text-decoration:none;background:var(--hover);border-top-color:var(--btn)}
.tile .ico{color:var(--link);height:28px}
.tile .ico svg{width:28px;height:28px}
.tile .t{font-size:15px;font-weight:600;margin:10px 0 2px}
.tile .d{font-size:12px;color:var(--muted);line-height:1.5}
/* start-page shortcuts (speed dial) */
.schdr{font-size:12px;font-weight:600;color:var(--muted);letter-spacing:.3px;margin:26px 0 6px;text-align:center}
body.hasbg .schdr{color:rgba(255,255,255,.85);text-shadow:0 1px 3px rgba(0,0,0,.5)}
.scgrid{display:flex;flex-wrap:wrap;justify-content:center;gap:12px;margin:22px 0 0}
.scgrid .sc{position:relative;width:92px}
.scgrid .sclink,.scgrid .scadd{display:flex;flex-direction:column;align-items:center;gap:8px;padding:12px 6px;border-radius:12px;color:var(--fg)}
.scgrid .sclink:hover,.scgrid .scadd:hover{background:var(--hover);text-decoration:none}
.scgrid .scico{width:48px;height:48px;border-radius:14px;display:flex;align-items:center;justify-content:center;color:#fff;font-size:20px;font-weight:600}
.scgrid img.scico{object-fit:contain;background:#fff;padding:9px}
.scgrid button.sclink{border:0;background:none;font:inherit;cursor:pointer}
/* folder tile: a 2x2 mini-grid of the first items */
.scgrid .scico.fold{display:grid;grid-template-columns:1fr 1fr;grid-template-rows:1fr 1fr;gap:3px;padding:7px;background:var(--layer2)}
.scgrid .scico.fold img,.scgrid .scico.fold span{width:100%;height:100%;border-radius:4px;object-fit:contain;background:#fff;color:#fff;font-size:8px;font-weight:600;display:flex;align-items:center;justify-content:center}
/* folder popover */
.scgrid .scpop{display:none;position:absolute;top:92px;left:50%;transform:translateX(-50%);z-index:20;min-width:210px;max-height:300px;overflow:auto;background:var(--layer);border:1px solid var(--line);border-radius:12px;box-shadow:0 10px 30px rgba(0,0,0,.3);padding:6px;text-align:left}
.scgrid .scpop.open{display:block}
.scpop .pi{display:flex;align-items:center}
.scpop .pi>a{display:flex;align-items:center;gap:8px;flex:1;min-width:0;padding:6px 8px;border-radius:8px;color:var(--fg);font-size:13px}
.scpop .pi>a:hover{background:var(--hover);text-decoration:none}
.scpop .pi>a>:first-child{width:18px;height:18px;flex:0 0 18px;border-radius:4px;object-fit:contain;background:#fff;color:#fff;font-size:10px;font-weight:600;display:flex;align-items:center;justify-content:center}
.scpop .pi>a>span:last-child{overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.scpop .pidel{padding:6px 8px;color:var(--muted);border-radius:8px}
.scpop .pidel:hover{background:var(--error);color:#fff;text-decoration:none}
.scpop .piadd{display:block;padding:7px 8px;color:var(--link);border-radius:8px;font-size:13px}
.scpop .piadd:hover{background:var(--hover);text-decoration:none}
body.hasbg .scgrid .scpop{color:var(--fg)}
.scgrid .scico.add{background:var(--layer2);color:var(--muted);font-weight:300;font-size:26px}
.scgrid .sct{font-size:12px;max-width:88px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.scgrid .scdel{position:absolute;top:0;right:4px;width:20px;height:20px;border-radius:50%;background:var(--layer2);color:var(--muted);display:none;align-items:center;justify-content:center;font-size:15px;line-height:1}
.scgrid .sc:hover .scdel{display:flex}
.scgrid .scdel:hover{background:var(--error);color:#fff;text-decoration:none}
.scgrid .scedit{position:absolute;top:0;right:28px;width:20px;height:20px;border-radius:50%;background:var(--layer2);color:var(--muted);display:none;align-items:center;justify-content:center;font-size:12px;line-height:1}
.scgrid .sc:hover .scedit{display:flex}
.scgrid .scedit:hover{background:var(--btn);color:#fff;text-decoration:none}
body.hasbg .scgrid .sclink,body.hasbg .scgrid .scadd,body.hasbg .scgrid .sct{color:#fff;text-shadow:0 1px 3px rgba(0,0,0,.5)}
body.hasbg .scgrid .sclink:hover,body.hasbg .scgrid .scadd:hover{background:rgba(255,255,255,.14)}
.feed{margin:44px 0 0;text-align:left}
.feed h2{font-size:13px;font-weight:600;color:var(--muted);letter-spacing:.3px;margin:0 0 12px;display:flex;align-items:center;gap:8px}
.feed h2 .live{width:7px;height:7px;border-radius:50%;background:#da1e28;box-shadow:0 0 0 0 rgba(218,30,40,.5);animation:pulse 2s infinite}
@keyframes pulse{0%{box-shadow:0 0 0 0 rgba(218,30,40,.5)}70%{box-shadow:0 0 0 6px rgba(218,30,40,0)}100%{box-shadow:0 0 0 0 rgba(218,30,40,0)}}
.feed a.cve{display:flex;align-items:center;gap:12px;padding:12px 16px;background:var(--layer);border:1px solid var(--line);
  border-radius:6px;margin-bottom:8px;color:var(--fg)}
.feed a.cve:hover{text-decoration:none;border-color:var(--btn);background:var(--hover)}
.feed .skrow{pointer-events:none}
.feed .skrow .skb{display:inline-block;height:13px;border-radius:7px;
    background:linear-gradient(90deg,rgba(128,128,128,.14) 25%,rgba(128,128,128,.3) 37%,rgba(128,128,128,.14) 63%);
    background-size:400% 100%;animation:wxshimmer 1.3s ease-in-out infinite}
body.hasbg .feed .skrow .skb{background:linear-gradient(90deg,rgba(255,255,255,.22) 25%,rgba(255,255,255,.44) 37%,rgba(255,255,255,.22) 63%);background-size:400% 100%}
.feed .id{font-family:'IBM Plex Mono',monospace;font-size:13px;font-weight:600;color:var(--link);white-space:nowrap}
.feed .nm{flex:1;font-size:13px;color:var(--fg);overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.feed .dt{font-size:12px;color:var(--muted);white-space:nowrap}
.feed .rw{font-size:11px;font-weight:600;color:#fff;background:#da1e28;border-radius:10px;padding:1px 8px;white-space:nowrap}
.foot{color:var(--helper);font-size:12px;margin:40px 0 0}
.credit{color:var(--muted);font-size:12px;margin:10px 0 0;letter-spacing:.3px}
.credit b{color:var(--fg);font-weight:600}
.credit a{color:inherit} .credit a:hover{text-decoration:underline}
body.hasbg .credit a{color:#fff}
.privnote{max-width:620px;margin:18px auto 0;padding:12px 16px;font-size:13px;line-height:1.5;text-align:left;
  background:var(--layer);border-left:3px solid #8d8d8d;color:var(--fg)}
body.hasbg .privnote{background:rgba(20,20,28,.72);color:#f4f4f4;backdrop-filter:blur(6px)}
.copy{color:var(--helper);font-size:12px;margin:6px 0 24px;letter-spacing:.3px}
body.hasbg .copy{color:#e0e0e0;text-shadow:0 1px 10px rgba(0,0,0,.6)}
body.hasbg .copy a{color:#fff;text-decoration:underline}
/* latest cybersecurity news */
.news a.it{display:flex;align-items:center;gap:12px;padding:12px 16px;background:var(--layer);border:1px solid var(--line);
  border-top:0;color:var(--fg)}
.news a.it:first-of-type{border-top:1px solid var(--line)}
.news a.it:hover{text-decoration:none;border-color:var(--btn);background:var(--hover)}
.news .srcc{flex:none;width:140px;display:flex;justify-content:center}  /* fixed column so titles line up */
.news .src{display:inline-block;font-size:11px;font-weight:600;line-height:20px;color:var(--link);white-space:nowrap;
  text-align:center;padding:0 10px;margin:0;border-radius:10px}  /* pill hugs the source name */
.news .tt{flex:1;font-size:13px;color:var(--fg);overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.news .dt{font-size:12px;color:var(--muted);white-space:nowrap}
.feed h2 .live.blue{background:var(--btn);animation:none}
body.hasbg .news a.it{background:rgba(255,255,255,.88);border-color:rgba(0,0,0,.08);color:#161616;backdrop-filter:blur(6px)}
body.hasbg .news .tt{color:#161616}
:root[data-theme=dark] body.hasbg .news a.it{background:rgba(20,20,28,.72);border-color:rgba(255,255,255,.12)}
:root[data-theme=dark] body.hasbg .news .tt{color:#f4f4f4}

/* "Customize": button bottom-right; opens a large centered panel (left sidebar + cards), Brave-style */
details.cust{position:fixed;right:20px;bottom:20px;z-index:50;text-align:left}
details.cust summary{list-style:none;cursor:pointer;display:flex;align-items:center;gap:8px;font-size:13px;font-weight:600;
  padding:9px 16px;border-radius:20px;background:var(--layer);color:var(--fg);border:1px solid var(--line);
  box-shadow:0 2px 10px rgba(0,0,0,.18);position:relative;z-index:1}
details.cust summary::-webkit-details-marker{display:none}
details.cust summary:hover{background:var(--hover)}
details.cust[open] summary{background:var(--btn);color:#fff;border-color:var(--btn)}
details.cust[open]::before{content:"";position:fixed;inset:0;background:rgba(0,0,0,.55);backdrop-filter:blur(2px)}
.cmodal{position:fixed;left:50%;top:50%;transform:translate(-50%,-50%);display:flex;
  width:min(880px,calc(100vw - 32px));height:min(620px,calc(100vh - 48px));
  background:var(--bg);color:var(--fg);border-radius:18px;overflow:hidden;box-shadow:0 20px 60px rgba(0,0,0,.5)}
.cmodal .cnav{width:220px;flex:none;background:var(--layer);padding:22px 14px;display:flex;flex-direction:column;gap:2px}
.cmodal .cnav h3{font-size:20px;font-weight:600;margin:2px 6px 18px}
.cnavitem{display:flex;align-items:center;gap:12px;padding:10px 12px;border-radius:10px;color:var(--fg);font-size:14px;cursor:pointer}
.cnavitem:hover{background:var(--hover);text-decoration:none}
.cnavitem.on{background:var(--hover);color:var(--link);font-weight:600}
.cnavitem svg{width:18px;height:18px;flex:none}
.cmodal .cbody{flex:1;min-width:0;overflow:auto;padding:24px 28px;position:relative}
/* Close sits on the modal itself (not inside the scrolling .cbody), so it stays pinned top-right while the
   body scrolls; z-index keeps it above the sticky Done footer, and a solid backdrop keeps it legible over
   any wallpaper thumbnail scrolling beneath it. */
.cmodal .x{position:absolute;right:16px;top:14px;z-index:3;width:34px;height:34px;display:flex;align-items:center;justify-content:center;border-radius:50%;background:var(--bg);color:var(--fg);cursor:pointer}
.cmodal .x:hover{background:var(--hover)}
.cmodal h2{font-size:17px;font-weight:600;margin:2px 0 8px}
.cmodal h4{font-size:12px;font-weight:600;color:var(--muted);letter-spacing:.3px;margin:22px 0 10px}
.csec{display:none}
.csec.on{display:block}
.ctog{display:flex;align-items:center;justify-content:space-between;gap:12px;padding:14px 2px;border-bottom:1px solid var(--line);color:var(--fg)}
.ctog:hover{text-decoration:none}
.ctog b{font-weight:400;font-size:14px}
.ctog small{display:block;color:var(--muted);font-size:12px;margin-top:2px}
.ctog .sw{flex:none;width:42px;height:24px;border-radius:12px;background:var(--layer2);position:relative;transition:background .15s}
.ctog .sw::after{content:"";position:absolute;top:3px;left:3px;width:18px;height:18px;border-radius:50%;background:#fff;transition:left .15s}
.ctog.on .sw{background:var(--btn)}
.ctog.on .sw::after{left:21px}
.cgrid{display:grid;grid-template-columns:1fr 1fr;gap:18px;margin:16px 0 0}
.cgrid.small{grid-template-columns:repeat(3,1fr);gap:14px}
.ccardwrap{position:relative}
.ccard{display:block;position:relative;aspect-ratio:16/10;border-radius:12px;overflow:hidden;background:var(--layer2)}
/* clean selection ring with a gap, like a browser's thumbnail picker (not a border flush on the art) */
.ccardwrap:hover .ccard{box-shadow:0 0 0 2px var(--bg),0 0 0 4px var(--strong)}
.ccard.on{box-shadow:0 0 0 2px var(--bg),0 0 0 4px var(--btn)}
.ccard.on:hover,.ccardwrap:hover .ccard.on{box-shadow:0 0 0 2px var(--bg),0 0 0 4px var(--btn)}
.ccard:hover{text-decoration:none}
.ccard.photo{background:linear-gradient(135deg,#0f62fe,#8a3ffc 50%,#da1e28)}
.ccard.video{background:linear-gradient(135deg,#001141,#0f62fe 60%,#08bdba)}
.ccard.plain{background:var(--bg);outline:1px solid var(--line);outline-offset:-2px}
.ccard.up{display:flex;align-items:center;justify-content:center;background:var(--layer);border:2px dashed var(--line)}
.ccard .upicon{font-size:24px;color:var(--muted)}
.ccard .thumb{position:absolute;inset:0;background-size:cover;background-position:center}
.ccard .chk{position:absolute;right:8px;bottom:8px;width:24px;height:24px;border-radius:50%;background:var(--btn);color:#fff;display:flex;align-items:center;justify-content:center;font-size:13px}
.clabel{text-align:center;font-size:13px;margin:8px 0 0}
.cdel{position:absolute;right:8px;top:8px;width:30px;height:30px;display:none;align-items:center;justify-content:center;border-radius:8px;background:rgba(0,0,0,.5);color:#fff}
.ccardwrap:hover .cdel{display:flex}
.cdel:hover{background:var(--error);text-decoration:none}
.cswatches{display:grid;grid-template-columns:repeat(8,1fr);gap:8px}
.csw{height:34px;border-radius:8px;border:2px solid transparent;outline:1px solid var(--line)}
.csw:hover{outline:2px solid var(--fg)}
.csw.on{border-color:#fff;outline:2px solid var(--btn)}
.civs{display:flex;flex-wrap:wrap;gap:6px}
.civ{font-size:12px;padding:6px 12px;border-radius:14px;background:var(--layer2);color:var(--fg)}
.civ:hover{background:var(--hover);text-decoration:none}
.civ.on{background:var(--btn);color:#fff;font-weight:600}
@media (max-width:620px){.cmodal{flex-direction:column;height:min(90vh,620px)}.cmodal .cnav{width:auto;flex-direction:row;overflow:auto;padding:10px}.cmodal .cnav h3{display:none}}

/* daily background photo (Brave-style): full-bleed, with a scrim so content stays legible */
body.hasbg{background:#0b0b10}
body.hasbg::before{content:"";position:fixed;inset:0;z-index:-2;background-size:cover;background-position:center;
  background-image:var(--wyrm-bg);opacity:0;transition:opacity 1.1s ease}
/* smooth scrolling: the fixed background layers live on their own GPU layers, so scrolling only moves the page
   over them (no fixed background-attachment, which repaints the whole screen on every scroll step) */
body.hasbg::before,body.hasbg::after,.bgvideo,#bgnext{will-change:transform;transform:translateZ(0);backface-visibility:hidden}
body.hasbg.bg-ready::before{opacity:1}
body.hasbg.bg-instant::before{transition:none}  /* already cached (back to Home): show at once, no fade */  /* fade in once the image has loaded: no pop / blink */
.bgvideo{position:fixed;inset:0;width:100%;height:100%;object-fit:cover;z-index:-2;border:0;pointer-events:none;
  opacity:0;transition:opacity 1.1s ease}
.bgvideo.on{opacity:1}
/* next wallpaper: loaded off-screen, then cross-faded over the current one */
#bgnext{position:fixed;inset:0;z-index:-2;background-size:cover;background-position:center;opacity:0;
  transition:opacity 1.6s ease;pointer-events:none}
#bgnext.on{opacity:1}
body.hasbg::after{content:"";position:fixed;inset:0;z-index:-1;
  background:linear-gradient(180deg,rgba(8,8,14,.55),rgba(8,8,14,.72));transition:background 1.2s ease}
/* bright sunny daytime sky: the live scene sets .bg-daylight so the legibility scrim lifts and the blue shows
   through (white page text keeps its own text-shadow; cards carry their own translucent backing) */
body.hasbg.bg-daylight::after{background:linear-gradient(180deg,rgba(8,8,14,.16),rgba(8,8,14,.40))}
/* light wallpaper (e.g. Wyrm light): a soft light scrim and dark page text, so a white background reads white
   and stays legible instead of being dimmed to grey by the dark scrim and showing invisible white text */
body.hasbg.bg-light::after{background:linear-gradient(180deg,rgba(236,240,248,.28),rgba(236,240,248,.55))}
body.hasbg.bg-light .wordmark,body.hasbg.bg-light .tagline,body.hasbg.bg-light .modeline,body.hasbg.bg-light .foot,
body.hasbg.bg-light .credit,body.hasbg.bg-light .credit a{color:#0b1020;text-shadow:0 1px 10px rgba(255,255,255,.7)}
body.hasbg.bg-light .infobar .clock{color:#0b1020;text-shadow:0 1px 3px rgba(255,255,255,.7)}
body.hasbg.bg-light .infobar .date{color:rgba(11,16,32,.82);text-shadow:0 1px 3px rgba(255,255,255,.7)}
body.hasbg.bg-light .schdr,body.hasbg.bg-light .scgrid .sclink,body.hasbg.bg-light .scgrid .scadd,
body.hasbg.bg-light .scgrid .sct{color:#0b1020;text-shadow:0 1px 3px rgba(255,255,255,.7)}
body.hasbg.bg-light .copy{color:#2b303a;text-shadow:0 1px 10px rgba(255,255,255,.7)}
body.hasbg.bg-light .copy a{color:#0b1020}
body.hasbg.bg-light .feed h2{color:#0b1020;text-shadow:0 1px 8px rgba(255,255,255,.6)}
/* weather chip in the info bar: white text sits on a near-transparent white pill, so on a light wallpaper
   it must flip to dark text on a lightly tinted pill or it vanishes */
body.hasbg.bg-light .infobar .wx{color:#0b1020;background:rgba(255,255,255,.72);
  border-color:rgba(11,16,32,.14);text-shadow:0 1px 2px rgba(255,255,255,.5)}
body.hasbg.bg-light .infobar .wx .wxmeta,body.hasbg.bg-light .infobar .wx .feels,
body.hasbg.bg-light .infobar .wx .dot{color:rgba(11,16,32,.78)}
body.hasbg.bg-light .infobar .wx .loc{color:#0b1020}
body.hasbg.bg-light .logo{filter:none}
body.hasbg .wordmark,body.hasbg .tagline,body.hasbg .modeline,body.hasbg .foot,body.hasbg .credit{color:#f4f4f4;text-shadow:0 1px 10px rgba(0,0,0,.6)}
body.hasbg .logo{filter:drop-shadow(0 2px 10px rgba(0,0,0,.5))}
/* cards follow the theme — light & translucent in light mode, dark & translucent in dark mode */
body.hasbg .pill{background:rgba(255,255,255,.80);color:#161616;backdrop-filter:blur(6px)}
body.hasbg .pill b{color:#161616}
body.hasbg .tile,body.hasbg .feed a.cve{background:rgba(255,255,255,.88);border-color:rgba(0,0,0,.08);color:#161616;backdrop-filter:blur(6px)}
body.hasbg .tile .d{color:#525252}
body.hasbg .feed .nm{color:#161616}
body.hasbg .ex a{background:rgba(255,255,255,.82);color:#161616}
:root[data-theme=dark] body.hasbg .pill{background:rgba(255,255,255,.12);color:#f4f4f4}
:root[data-theme=dark] body.hasbg .pill b{color:#fff}
:root[data-theme=dark] body.hasbg .tile,:root[data-theme=dark] body.hasbg .feed a.cve{background:rgba(20,20,28,.72);border-color:rgba(255,255,255,.12);color:#f4f4f4}
:root[data-theme=dark] body.hasbg .tile .d{color:#c6c6c6}
:root[data-theme=dark] body.hasbg .feed .nm{color:#f4f4f4}
:root[data-theme=dark] body.hasbg .ex a{background:rgba(255,255,255,.12);color:#f4f4f4}
body.hasbg .credit b{color:#ffffff}
/* the team label keeps its team colour on a wallpaper too (Blue team in blue, Red team in red),
   lifted to brighter tones so it still reads over a dark photo/scene */
body.hasbg .modeline b{color:#78a9ff;text-shadow:0 1px 10px rgba(0,0,0,.6)}
body.hasbg .modeline.red b{color:#ff8389;text-shadow:0 1px 10px rgba(0,0,0,.6)}
/* frosted glass over the background image/video (Carbon colours and type, softly rounded corners) */
body.hasbg .tile,body.hasbg .feed a.cve,body.hasbg .news a.it{
  backdrop-filter:blur(10px) saturate(150%);-webkit-backdrop-filter:blur(10px) saturate(150%);
  box-shadow:0 8px 30px rgba(0,0,0,.18)}
body.hasbg .big input{background:rgba(255,255,255,.88);border:1px solid rgba(255,255,255,.65);
  backdrop-filter:blur(10px) saturate(150%);-webkit-backdrop-filter:blur(10px) saturate(150%);
  box-shadow:0 8px 30px rgba(0,0,0,.18);color:#161616}   /* QA-U7: WCAG-AA contrast in Light theme */
body.hasbg .big input::placeholder{color:rgba(0,0,0,.62)}
body.hasbg .big .mag{color:rgba(0,0,0,.62);z-index:1}   /* QA-U7: keep the magnifier above the input's backdrop */
body.hasbg .pill,body.hasbg .ex a{backdrop-filter:blur(12px) saturate(160%);
  -webkit-backdrop-filter:blur(12px) saturate(160%);border:1px solid rgba(255,255,255,.35)}
/* light wallpaper: the backdrop is white, so chips, status pills and example links must stay dark-on-light
   whatever the theme — the dark-theme rules above would otherwise leave faint light text on white */
:root body.hasbg.bg-light .pill,:root body.hasbg.bg-light .ex a{
  background:rgba(255,255,255,.88);color:#0b1020;border:1px solid rgba(11,16,32,.14)}
:root body.hasbg.bg-light .pill b{color:#0b1020}
:root body.hasbg.bg-light .ex .lbl{color:#2b303a;text-shadow:0 1px 3px rgba(255,255,255,.7)}
:root body.hasbg.bg-light .credit b{color:#0b1020}
/* on the white wallpaper the team label stays team-coloured, in the darker tones that read on white */
:root body.hasbg.bg-light .modeline b{color:#0f62fe;text-shadow:0 1px 3px rgba(255,255,255,.7)}
:root body.hasbg.bg-light .modeline.red b{color:#da1e28;text-shadow:0 1px 3px rgba(255,255,255,.7)}
:root[data-theme=dark] body.hasbg .big input{background:rgba(20,20,28,.55);border:1px solid rgba(255,255,255,.18);
  color:#f4f4f4}
:root[data-theme=dark] body.hasbg .big input::placeholder{color:rgba(255,255,255,.55)}
:root[data-theme=dark] body.hasbg .big .mag{color:rgba(255,255,255,.7)}
:root[data-theme=dark] body.hasbg .tile,:root[data-theme=dark] body.hasbg .feed a.cve,
:root[data-theme=dark] body.hasbg .news a.it{box-shadow:0 8px 30px rgba(0,0,0,.35)}
body.hasbg .foot{color:#e0e0e0}
body.hasbg .feed h2{color:#f4f4f4;text-shadow:0 1px 8px rgba(0,0,0,.6)}
/* ---- responsive start page: medium (side panel open / small window) and narrow widths ---- */
main.home{padding-bottom:96px}  /* room so the floating Customize button never covers the last row */
@media (max-width:820px){
  main.home{padding-left:20px;padding-right:20px}
  .grid{grid-template-columns:1fr 1fr;gap:12px}
  .news .srcc{width:124px;justify-content:flex-start}
  .news .tt,.feed .nm{white-space:normal;display:-webkit-box;-webkit-line-clamp:2;-webkit-box-orient:vertical;line-height:1.4}
  .feed a.cve,.news a.it{align-items:flex-start;padding:12px 14px}
  .feed .dt,.news .dt{padding-top:1px}
}
@media (max-width:560px){
  main.home{padding-top:4vh;padding-left:14px;padding-right:14px}
  .logo{width:56px;height:56px;margin-bottom:12px}
  .wordmark{font-size:22px}
  .big input{padding-right:92px}
  .big button{width:84px}
  .grid{grid-template-columns:1fr}
  .tile{padding:14px 16px}
  /* news: source + time on one line, headline underneath */
  .news a.it{flex-wrap:wrap;gap:4px 10px}
  .news .tt{order:3;flex-basis:100%}
  .news .dt{margin-left:auto}
  .feed a.cve{flex-wrap:wrap;gap:4px 10px}
  .feed .nm{order:3;flex-basis:100%}
  .feed .dt{margin-left:auto}
  details.cust{right:12px;bottom:12px}
  details.cust summary{padding:8px 12px}
}
"""

# Tor window start page: purple field + a faint onion watermark, drawn with inline SVG (no network).
_TOR_ONION_SVG = (
    "<svg xmlns='http://www.w3.org/2000/svg' width='340' height='340' viewBox='0 0 24 24' fill='none' "
    "stroke='#9b5de5' stroke-width='0.6' opacity='0.55'>"
    "<circle cx='12' cy='13' r='8.2'/><circle cx='12' cy='13' r='5.4'/><circle cx='12' cy='13' r='2.6'/>"
    "<path d='M12 4.8V2'/><path d='M9.2 5.4C9.2 3.8 10.3 3 12 3'/><path d='M14.8 5.4C14.8 3.8 13.7 3 12 3'/>"
    "</svg>")
_TOR_ONION = "data:image/svg+xml;base64," + base64.b64encode(_TOR_ONION_SVG.encode()).decode()
TOR_BG_CSS = (
    "body.tor::before{background:radial-gradient(circle at 50% 30%,#3c2252 0%,#20122e 55%,#0e0818 100%)!important;"
    "opacity:1}"
    f"body.tor::after{{background:url('{_TOR_ONION}') center 24%/300px no-repeat,"
    "linear-gradient(180deg,rgba(14,8,24,.25),rgba(14,8,24,.55))!important}"
    "body.tor .wordmark b{color:#c9a6ff}"
)

def _ico(paths: str) -> str:
    return ("<svg viewBox='0 0 24 24' fill='none' stroke='currentColor' stroke-width='1.7' "
            f"stroke-linecap='round' stroke-linejoin='round'>{paths}</svg>")

TILE_ICONS = {
    "scan": "<path d='M12 3l8 3v5c0 5-3.5 8-8 10-4.5-2-8-5-8-10V6z'/><path d='M9 12l2 2 4-4'/>",
    "cve": "<circle cx='11' cy='11' r='7'/><path d='M21 21l-4.3-4.3'/>",
    "recon": "<circle cx='12' cy='12' r='9'/><path d='M3 12h18'/><path d='M12 3a14 14 0 0 1 0 18 14 14 0 0 1 0-18z'/>",
    "tor": ("<path d='M12 6.5c-1.2 2.4-7 4.6-7 9.2a7 7 0 0 0 14 0c0-4.6-5.8-6.8-7-9.2z'/>"   # onion bulb
            "<path d='M12 10c-.9 1.8-4.3 3.1-4.3 5.9a4.3 4.3 0 0 0 8.6 0c0-2.8-3.4-4.1-4.3-5.9z'/>"      # middle layer
            "<path d='M12 13.4c-.5 1-1.8 1.6-1.8 2.7a1.8 1.8 0 0 0 3.6 0c0-1.1-1.3-1.7-1.8-2.7z'/>"     # core
            "<path d='M12 6.5V4.2'/><path d='M12 4.6c.6-1.6 2-2.3 3.8-2.2'/>"),                        # sprout
    "learn": "<path d='M3 6l9-3 9 3-9 3z'/><path d='M7 9v5c0 1.5 2.5 3 5 3s5-1.5 5-3V9'/><path d='M21 6v6'/>",
    "bounty": "<circle cx='12' cy='12' r='9'/><circle cx='12' cy='12' r='5'/><circle cx='12' cy='12' r='1.4' fill='currentColor'/>",
}

TILES = [  # curated and compact: works for pros and newcomers alike
    ("scan", "Scan this page", "Grade the current page's security in the panel", "wyrm://do?a=scan"),
    ("cve", "Look up a CVE", "Risk-ranked by real-world exploitation (KEV + EPSS)", "wyrm://sec?q=CVE-2021-44228"),
    ("recon", "Recon a domain", "Subdomains, archived URLs and exposed files", "wyrm://do?a=recon"),
    ("tor", "Tor window", "Private browsing through the Tor network", "wyrm://do?a=tor"),
    ("learn", "Learn cybersecurity", "Courses and labs from ByKh", "https://learn.bykh.org/cybersecurity"),
    ("bounty", "Find bug bounties", "Programs you're authorized to test", "https://hackerone.com/directory/programs"),
]
SEV_COLORS = {"critical": "#da1e28", "high": "#ff832b", "medium": "#b28600", "low": "#4589ff", "info": "#6f6f6f"}
SEARCH_ICON = ("<svg width='20' height='20' viewBox='0 0 24 24' fill='none' stroke='currentColor' stroke-width='2' "
               "stroke-linecap='round'><circle cx='11' cy='11' r='7'/><path d='M21 21l-4.3-4.3'/></svg>")


def _sc_domain(u: str) -> str:
    from urllib.parse import urlparse
    try:
        h = urlparse(u if "://" in u else "//" + u).netloc.lower()   # "//host" parses as a netloc
        return h[4:] if h.startswith("www.") else h
    except ValueError:
        return u


def _sc_tile_icon(it: dict) -> str:
    """48px tile icon for a shortcut/top-site: its favicon if cached, else a coloured letter."""
    ic = it.get("icon") or ""
    if ic:
        return f"<img class='scico' src='{escape(ic, quote=True)}' alt=''>"
    d = _sc_domain(it.get("url", ""))
    letter = next((c for c in d if c.isalnum()), "?").upper()
    return f"<span class='scico' style='background:hsl({sum(ord(c) for c in d) % 360},52%,45%)'>{escape(letter)}</span>"


def _feed_skeleton(rows: int = 4) -> str:
    """Shimmering placeholder rows shown while a start-page feed (KEV / news) is still loading."""
    widths = ["30%", "48%", "38%", "55%", "42%"]
    cells = "".join(
        f"<div class='cve skrow' aria-busy='true'><span class='skb' style='width:92px'></span>"
        f"<span class='skb' style='width:{widths[i % len(widths)]}'></span>"
        f"<span class='skb' style='width:54px'></span></div>" for i in range(rows))
    return cells


def render_home(ctx: dict) -> str:
    from pathlib import Path
    try:
        logo = (Path(__file__).parent / "assets" / "icon.svg").read_text(encoding="utf-8")
        logo = logo[logo.index("<svg"):].replace("<svg", "<svg class='logo'", 1)
    except (OSError, ValueError):
        logo = ""
    eng = ctx.get("engagement")
    if eng:
        total = sum((ctx.get("counts") or {}).values())
        eng_pill = (f"<span class='pill eng'><b>{escape(eng['name'])}</b> · {len(eng['scope'])} in scope"
                    + (f" · {total} findings" if total else "") + "</span>")
    else:
        eng_pill = "<span class='pill'>Personal browsing</span>"
    status = ("<div class='status'>"
              "<span class='pill'><span class='dot'></span>Shields on</span>"
              "<span class='pill'><span class='dot'></span>HTTPS-Only</span>"
              f"{eng_pill}</div>")
    examples = ("<div class='ex'><span class='lbl'>Try:</span>"
                "<a href='wyrm://sec?q=CVE-2021-44228'>CVE-2021-44228</a>"
                "<a href='wyrm://sec?q=log4j'>log4j</a>"
                "<a href='wyrm://sec?q=1.1.1.1'>1.1.1.1</a>"
                "<a href='wyrm://sec?q=CWE-79'>CWE-79</a></div>")
    tiles = "".join(f"<a class='tile' href='{escape(u, quote=True)}'><div class='ico'>{_ico(TILE_ICONS[key])}</div>"
                    f"<div class='t'>{escape(t)}</div><div class='d'>{escape(d)}</div></a>" for key, t, d, u in TILES)
    # start-page shortcuts (speed dial) — the user's own sites/tools; add / remove like other browsers.
    # None (e.g. Tor windows) hides the row entirely; a list (possibly empty) shows it with the "Add" tile.
    from urllib.parse import quote
    sc_list = ctx.get("shortcuts")
    shortcuts_html = ""
    if sc_list is not None:
        sc_tiles = ""
        for i, s in enumerate(sc_list):
            if s.get("is_folder") or isinstance(s.get("items"), list):
                continue   # folders live on the top bookmarks bar, not the start-page grid
            u = s.get("url", "")
            title = s.get("title") or _sc_domain(u) or u
            sc_tiles += (f"<div class='sc'><a class='sclink' href='{escape(u, quote=True)}' title='{escape(u, quote=True)}'>"
                         f"{_sc_tile_icon(s)}<span class='sct'>{escape(title)}</span></a>"
                         f"<a class='scedit' href='wyrm://do?a=sc-edit-url&amp;u={quote(u, safe='')}' "
                         f"title='Edit shortcut'>&#9998;</a>"
                         f"<a class='scdel' href='wyrm://do?a=sc-del-url&amp;u={quote(u, safe='')}' "
                         f"onclick=\"this.closest('.sc').remove()\" title='Remove shortcut'>&times;</a></div>")
        shortcuts_html = ("<div class='scgrid'>" + sc_tiles
                          + "<a class='sc scadd' href='wyrm://do?a=sc-add' title='Add a shortcut'>"
                            "<span class='scico add'>+</span><span class='sct'>Add</span></a></div>")
    # "Most visited" — auto tiles from history (like other browsers); × hides one (no reload)
    ts_list = ctx.get("top_sites") or []
    if ts_list:
        ts_tiles = "".join(
            f"<div class='sc'><a class='sclink' href='{escape(t['url'], quote=True)}' title='{escape(t['url'], quote=True)}'>"
            f"{_sc_tile_icon(t)}<span class='sct'>{escape(t.get('title') or _sc_domain(t['url']))}</span></a>"
            f"<a class='scdel' href='wyrm://do?a=topsite-hide&amp;u={quote(t['url'], safe='')}' "
            f"onclick=\"this.closest('.sc').remove()\" title='Remove'>&times;</a></div>" for t in ts_list)
        shortcuts_html += (f"<div id='ts-sec'><h2 class='schdr'>Most visited</h2>"
                           f"<div class='scgrid'>{ts_tiles}</div></div>")
    feed = ""
    kev = ctx.get("kev") or []
    if kev:
        rows = "".join(
            f"<a class='cve' href='wyrm://sec?q={escape(k['id'])}'><span class='id'>{escape(k['id'])}</span>"
            f"<span class='nm'>{escape(k['vendor'])} {escape(k['product'])} — {escape(k['name'])}</span>"
            + ("<span class='rw'>ransomware</span>" if k.get("ransomware") else "")
            + f"<span class='dt'>{escape(k['added'])}</span></a>" for k in kev)
        feed = ("<section class='feed'><h2><span class='live'></span>LATEST EXPLOITED-IN-THE-WILD VULNERABILITIES "
                "· CISA KEV</h2>" + rows + "</section>")
    elif ctx.get("kev_loading"):
        feed = ("<section class='feed'><h2><span class='live'></span>LATEST EXPLOITED-IN-THE-WILD VULNERABILITIES "
                "· CISA KEV</h2>" + _feed_skeleton(4) + "</section>")
    news_html = ""
    news = ctx.get("news") or []
    if news:
        from .security.news import ago
        rows = "".join(
            f"<a class='it' href='{escape(n['url'], quote=True)}' title='{escape(n['title'], quote=True)}'>"
            f"<span class='srcc'><span class='src'>{escape(n['source'])}</span></span><span class='tt'>{escape(n['title'])}</span>"
            f"<span class='dt'>{escape(ago(n['date']))}</span></a>" for n in news)
        news_html = ("<section class='feed news'><h2><span class='live blue'></span>LATEST CYBERSECURITY NEWS</h2>"
                     + rows + "</section>")
    elif ctx.get("news_loading"):
        news_html = ("<section class='feed news'><h2><span class='live blue'></span>LATEST CYBERSECURITY NEWS</h2>"
                     + _feed_skeleton(4) + "</section>")
    # info bar: live clock (date + time, drawn here) and, when available, location + weather
    wx = ctx.get("weather") or {}
    wx_on = ctx.get("weather_on", True)      # show conditions (emoji/temp/description)
    loc_on = ctx.get("location_on", True)    # show the city
    wx_html = ""
    if wx and (wx_on or loc_on):
        # Apple-Weather-style block: a big light temperature, and beside it ➤ city / condition / feels like · H · L
        loc = wx.get("city") or wx.get("country") or ""
        deg = lambda c: f"{_round_temp(c)}°"   # noqa: E731
        temp = deg(wx["temp_c"]) if wx.get("temp_c") is not None else ""
        big = cond_line = meta = icon = ""
        if wx_on:
            if wx.get("emoji"):
                icon = f"<span class='wxicon' aria-hidden='true'>{escape(wx['emoji'])}</span>"
            if temp:
                big = (f"<span class='wxcond wxbig'><span class='temp' title='{escape(_wx_tip(wx), quote=True)}'>"
                       f"{escape(temp)}</span></span>")
            # compact card, two lines: "➤ City · Condition" over "Feels like 7° · L:8° ━●━ H:12°".
            # W1: real spaces between parts (not just CSS gap), so words never run together
            cond_line = (f"<span class='wxcond desc'>{escape(wx.get('desc', ''))}</span>" if wx.get("desc") else "")
            bits = []
            if wx.get("feels_c") is not None:
                bits.append(f"<span class='feels'>Feels like {deg(wx['feels_c'])}</span>")
            hi, lo = wx.get("high_c"), wx.get("low_c")
            if hi is not None and lo is not None:
                # Apple-style day range: L ━━●━ H, the dot marking where "now" sits between today's low and high
                pos = 50.0 if hi <= lo or wx.get("temp_c") is None else \
                    max(0.0, min(100.0, (wx["temp_c"] - lo) * 100.0 / (hi - lo)))
                bits.append(f"<span class='lh' title=\"Today's low and high\">L:{deg(lo)} "
                            f"<span class='range'><i style='left:{pos:.0f}%'></i></span> H:{deg(hi)}</span>")
            meta = ("<span class='wxcond wxmeta'>" + " <span class='dot'>·</span> ".join(bits) + "</span>"
                    if bits else "")
        place = ""
        if loc_on:
            src = wx.get("loc_source")
            mark = ("<span class='here' aria-label='Your current location'>&#x27A4;</span>" if src in ("device", "wifi")
                    else "<span class='approx'>≈</span>" if src == "ip" else "")
            place = (f"<a class='loc' href='wyrm://do?a=weather-place' "
                     f"title='{escape(_loc_tip(wx), quote=True)}'>{mark}{escape(loc)}</a>" if loc else
                     "<a class='loc' href='wyrm://do?a=weather-place' title='Detect your location'>Detect location</a>")
        top = " <span class='dot'>·</span> ".join(x for x in (place, cond_line) if x)
        side = "".join(x for x in ((f"<span class='wxline'>{top}</span>" if top else ""), meta) if x)
        wx_html = (f"<div class='wx'>{icon}{big}<span class='wxside'>{side}</span></div>" if (big or side) else "")
    elif ctx.get("weather_loading") and (wx_on or loc_on):
        # weather/location is still being fetched — show a shimmering skeleton instead of empty space
        bars = (("<span class='skw' style='width:20px'></span>" if wx_on else "")
                + ("<span class='skw' style='width:84px'></span>" if loc_on else ""))
        wx_html = (f"<div class='wx wxskel' aria-busy='true' title='Loading weather…'>{bars}</div>")
    infobar = ("<div class='infobar'><div class='blk'><span class='clock' id='wyrm-clock'>--:--</span>"
               "<span class='date' id='wyrm-date'></span></div>"
               + "<span data-live='wx' style='display:contents'>"
               + wx_html
               + "</span></div>"
               "<script>(function(){var KEY='wyrm.clock12',mem=null;"
               "function g(){if(mem!==null)return mem;try{return localStorage.getItem(KEY)==='1';}catch(e){return false;}}"
               "function s(v){mem=v;try{localStorage.setItem(KEY,v?'1':'0');}catch(e){}}"
               "function p(n){return(n<10?'0':'')+n;}function t(){var d=new Date();"
               "var c=document.getElementById('wyrm-clock');if(!c)return;"
               "var h=d.getHours(),m=p(d.getMinutes()),ss=p(d.getSeconds());"
               "if(g()){var ap=h<12?' AM':' PM',hh=h%12;if(hh===0)hh=12;c.textContent=hh+':'+m+':'+ss+ap;}"
               "else{c.textContent=p(h)+':'+m+':'+ss;}"
               "document.getElementById('wyrm-date').textContent=d.toLocaleDateString(undefined,"
               "{weekday:'long',year:'numeric',month:'long',day:'numeric'});}"
               "var c0=document.getElementById('wyrm-clock');"
               "if(c0){c0.style.cursor='pointer';c0.title='Click to switch between 24-hour and AM/PM';"
               "c0.addEventListener('click',function(){s(!g());t();});}"
               "t();setInterval(t,1000);})();</script>")
    mode = ctx.get("mode", "blue")
    mode_line = (f"<p class='modeline {mode}'>"
                 + ("<b>Red team</b> · offensive — recon, test and report. Authorized targets only."
                    if mode == "red" else
                    "<b>Blue team</b> · defensive — protect, analyze and harden.")
                 + "</p>")
    body = (
        f"{logo}"
        "<p class='wordmark'><b>Wyrm</b> Browser</p>"
        + mode_line
        + infobar
        + "<form class='big' action='wyrm://go' method='get'>"
        f"<span class='mag'>{SEARCH_ICON}</span>"
        "<input type='text' name='q' autofocus autocomplete='off' "
        "placeholder='Search the web, or a CVE, IP, domain or URL'>"
        "<button type='submit'>Search</button></form>"
        + examples + status
        + "<div data-live='sc' style='display:contents'>" + shortcuts_html + "</div>"
        + ("<p class='privnote'><b>Private window</b> · pages you visit, cookies and site data are deleted when you "
           "close this window. Downloads and bookmarks you save are kept.</p>" if ctx.get("private") else "")
        + f"<div class='grid'>{tiles}</div>"
        + "<div data-live='feeds' style='display:contents'>" + news_html + feed + "</div>"
        + "<p class='foot'>Only test systems you own or are explicitly authorized to test.</p>"
        + "<p class='credit'>Built by <a href='https://bykh.org' title='bykh.org'><b>ByKh R&amp;D Group</b></a>"
          " · <b>HackPi</b> — Ethical Hackers Group · <a href='https://bykh.org'>bykh.org</a></p>"
        + ("<p class='copy'><a href='wyrm://help'>How to use Wyrm</a>"
           " · <a href='wyrm://docs'>Security tools guide</a>"
           " · <a href='wyrm://docs#ai-agents'>AI agents (MCP)</a>"
           f" · © {_years()} ByKh R&amp;D Group</p>")
    )
    if ctx.get("tor"):   # Tor window: purple + onion watermark background instead of a web photo
        html = _page("New tab", body, HOME_CSS + TOR_BG_CSS, "home")
        return html.replace("<body>", "<body class='hasbg tor'>", 1)
    bgc = ctx.get("bg") or {"mode": "random" if ctx.get("background") else "none"}
    bmode = bgc.get("mode", "random")
    # Customize lives outside <main>: main's entry animation would otherwise trap position:fixed inside it
    panel = _customize_panel(bgc, ctx.get("weather_on", True), ctx.get("location_on", True),
                             ctx.get("topsites_on", True))

    def page(css: str, cls: str = "") -> str:
        html = _page("New tab", body, css, "home").replace("</main>", "</main>" + panel + BG_FADE_JS, 1)
        return html.replace("<body>", f"<body class='{cls}'>", 1) if cls else html
    if bmode == "random":  # 4K tech/hacker wallpaper via wyrm://bg; same image for the chosen interval
        ver = ctx.get("bg_ver") or 0  # same wallpaper -> same URL -> cached, no re-download when going back Home
        url = f"wyrm://bg?v={ver}" if ver else f"wyrm://bg?r={secrets.token_hex(6)}"
        # switch when the current wallpaper expires (time left comes from the handler), then every interval
        left = int(ctx.get("bg_ms_left") or BG_ROTATE_MS) + 1000  # BG_ROTATE_MS = the user's interval
        # soft change: preload the next wallpaper, cross-fade it in, then make it the base layer
        body += ("<script>(function(){function swap(){var u='wyrm://bg?r='+Date.now(),im=new Image();"
                 "im.onload=function(){var n=document.createElement('div');n.id='bgnext';"
                 "n.style.backgroundImage=\"url('\"+u+\"')\";document.body.appendChild(n);"
                 "requestAnimationFrame(function(){requestAnimationFrame(function(){n.classList.add('on');});});"
                 "setTimeout(function(){document.documentElement.style.setProperty('--wyrm-bg',\"url('\"+u+\"')\");"
                 "setTimeout(function(){n.remove();},120);},1700);};im.src=u;}"
                 f"setTimeout(function(){{swap();setInterval(swap,{BG_ROTATE_MS});}},{left});}})();</script>")
        return page(HOME_CSS + f"\n:root{{--wyrm-bg:url('{url}')}}", "hasbg")
    if bmode == "weather":   # live wallpaper that matches the current weather (rain, snow, sun, clouds…)
        wx = ctx.get("weather") or {}
        scene = weather_scene(wx.get("code"), wx.get("is_day", True))
        canvas = (f"<canvas class='bgvideo on' id='bgcanvas'></canvas><script>{_anim_js(scene)}</script>")
        html = _page("New tab", body, HOME_CSS, "home").replace("</main>", "</main>" + canvas + panel, 1)
        return html.replace("<body>", "<body class='hasbg'>", 1)
    if bmode == "animated":   # a live wallpaper drawn by Wyrm itself (Canvas) — our own code, no video files
        scene = bgc.get("anim") if bgc.get("anim") in ANIM_SCENES else "aurora"
        canvas = (f"<canvas class='bgvideo on' id='bgcanvas'></canvas><script>{_anim_js(scene)}</script>")
        html = _page("New tab", body, HOME_CSS, "home").replace("</main>", "</main>" + canvas + panel, 1)
        return html.replace("<body>", "<body class='hasbg'>", 1)
    if bmode == "video_local":
        src = ctx.get("vid_url") or ""   # the user's own uploaded video, served from 127.0.0.1 (bgserver.py)
        if src:
            video = (f"<video class='bgvideo' autoplay muted loop playsinline preload='auto' "
                     f"src='{escape(src, quote=True)}' onloadeddata='this.classList.add(\"on\")'></video>")
            html = _page("New tab", body, HOME_CSS, "home").replace("</main>", "</main>" + video + panel, 1)
            return html.replace("<body>", "<body class='hasbg'>", 1)
        return _page("New tab", body, HOME_CSS, "home").replace("</main>", "</main>" + panel, 1)
    if bmode == "color" and bgc.get("color") in BG_COLOR_CSS:
        return page(HOME_CSS + f"\n:root{{--wyrm-bg:{BG_COLOR_CSS[bgc['color']]}}}"
                    "\nbody.hasbg::after{background:rgba(0,0,0,.12)}", "hasbg")
    if bmode == "image" and bgc.get("image_ver"):  # the user's own picture, served by wyrm://bgimg
        return page(HOME_CSS + f"\n:root{{--wyrm-bg:url('wyrm://bgimg?v={escape(str(bgc['image_ver']))}')}}", "hasbg")
    return page(HOME_CSS)


# fades the start-page background in once its image is ready (colors are ready at once)
BG_FADE_JS = ("<script>(function(){var b=document.body;if(!b.classList.contains('hasbg'))return;"
              "var v=getComputedStyle(document.documentElement).getPropertyValue('--wyrm-bg'),"
              "m=/url\\(['\"]?([^'\")]+)['\"]?\\)/.exec(v);"
              "var t0=performance.now();"
              "function ready(){if(performance.now()-t0<150)b.classList.add('bg-instant');b.classList.add('bg-ready');}"
              "if(!m){b.classList.add('bg-instant');requestAnimationFrame(ready);return;}"
              "var im=new Image();im.onload=im.onerror=ready;im.src=m[1];})();</script>")  # cached image: no fade


def _customize_panel(bgc: dict, weather_on: bool = True, location_on: bool = True, topsites_on: bool = True) -> str:
    """Bottom-right "Customize" button: a centered panel to pick the start-page background and how often the
    wallpaper changes (applied instantly, remembered). Stays open after a choice (wyrm://home#customize)."""
    m = bgc.get("mode", "random")
    has_img = bool(bgc.get("image_ver"))
    every = int(bgc.get("interval") or 30)

    TRASH = ("<svg width='16' height='16' viewBox='0 0 24 24' fill='none' stroke='currentColor' stroke-width='1.7' "
             "stroke-linecap='round' stroke-linejoin='round'><path d='M3 6h18M8 6V4h8v2M18 6l-1 14H7L6 6'/>"
             "<path d='M10 10v7M14 10v7'/></svg>")

    has_vid = bool(bgc.get("video_ver"))
    cur_anim = bgc.get("anim", "aurora")
    up_icon = "<span class='upicon'>&#8593;</span>"

    def card(href, cls, inner, label, on, del_href=None):
        chk = "<span class='chk'>&#10003;</span>" if on else ""
        dele = f"<a class='cdel' href='{del_href}' title='Delete'>{TRASH}</a>" if del_href else ""
        return (f"<div class='ccardwrap'><a class='ccard {cls}{' on' if on else ''}' href='{href}'>{inner}{chk}</a>"
                f"{dele}<div class='clabel'>{escape(label)}</div></div>")

    # --- big background cards (Brave-style grid) ---
    big = card("wyrm://do?a=bg&amp;mode=random", "photo", "", "Wyrm wallpapers", m == "random")
    if has_img:
        thumb = f"<span class='thumb' style=\"background-image:url('wyrm://bgimg?v={escape(str(bgc['image_ver']))}')\"></span>"
        big += card("wyrm://do?a=bg&amp;mode=image", "", thumb, "Your image", m == "image",
                    "wyrm://do?a=bg-remove-image")
    big += card("wyrm://do?a=bg-upload", "up", up_icon, "Use your own", False)
    big += card("wyrm://do?a=bg&amp;mode=none", "plain", "", "No background", m == "none")
    # --- live wallpaper cards (each previews its own scene, not a generic gradient) ---
    def _scene_thumb(key):
        # escape the CSS value: the Wyrm thumb embeds an SVG data URI with " quotes, which would otherwise close
        # the style="" attribute early and leak the rest of the CSS as visible text on the card.
        return f"<span class='thumb' style=\"background:{escape(SCENE_THUMBS.get(key, ''), quote=True)}\"></span>"
    live = card("wyrm://do?a=bg&amp;mode=weather", "", _scene_thumb("weather"), "Live weather", m == "weather")
    for key, label in ANIM_SCENES.items():
        live += card(f"wyrm://do?a=bg&amp;mode=animated&amp;anim={key}", "", _scene_thumb(key), label,
                     m == "animated" and cur_anim == key)
    if has_vid:
        live += card("wyrm://do?a=bg&amp;mode=video_local", "video", "", "Your video", m == "video_local",
                     "wyrm://do?a=bg-remove-video")
    live += card("wyrm://do?a=bg-upload-video", "up", up_icon, "Upload a video", False)
    # --- swatches + rotation intervals ---
    def _swatch(k, label, css):
        return (f"<a class='csw{' on' if m == 'color' and bgc.get('color') == k else ''}' title='{escape(label)}' "
                f"href='wyrm://do?a=bg&amp;mode=color&amp;color={k}' style='background:{css}'></a>")
    sws = "".join(_swatch(k, label, css) for k, label, css in BG_COLORS)
    gsws = "".join(_swatch(k, label, css) for k, label, css in BG_GRADIENTS)
    ivs = "".join(f"<a class='civ{' on' if mins == every else ''}' href='wyrm://do?a=bg-interval&amp;min={mins}'>{lbl}</a>"
                  for mins, lbl in BG_INTERVALS)
    # --- toggles ---
    show_bg = m != "none"
    bg_toggle = (f"<a class='ctog{' on' if show_bg else ''}' "
                 f"href='wyrm://do?a=bg&amp;mode={'none' if show_bg else 'random'}'>"
                 "<span><b>Show background</b></span><span class='sw'></span></a>")
    # toggles flip the matching start-page element in place (no page reload, panel stays open); the link persists it
    def _ctog(href, title, sub, on, js):
        return (f"<a class='ctog{' on' if on else ''}' href='{href}' onclick=\"{js}\">"
                f"<span><b>{title}</b><small>{sub}</small></span><span class='sw'></span></a>")
    _flip = "var o=this.classList.toggle('on');"
    wx_toggle = (
        _ctog("wyrm://do?a=weather-toggle", "Weather", "Show today's temperature and conditions", weather_on,
              _flip + "document.querySelectorAll('.wxcond').forEach(function(e){e.style.display=o?'':'none';});")
        + _ctog("wyrm://do?a=location-toggle", "Location", "Show your city on the start page", location_on,
                _flip + "document.querySelectorAll('.loc').forEach(function(e){e.style.display=o?'':'none';});")
        + _ctog("wyrm://do?a=topsites-toggle", "Most visited", "Show tiles for the sites you visit most", topsites_on,
                _flip + "var s=document.getElementById('ts-sec');if(s)s.style.display=o?'':'none';"))
    # --- icons / chrome ---
    I_IMG = ("<svg viewBox='0 0 24 24' fill='none' stroke='currentColor' stroke-width='1.6'>"
             "<rect x='3' y='4' width='18' height='16' rx='2'/><circle cx='8.5' cy='9.5' r='1.5'/>"
             "<path d='M4 18l5-5 4 4 3-3 4 4'/></svg>")
    I_START = ("<svg viewBox='0 0 24 24' fill='none' stroke='currentColor' stroke-width='1.6'>"
               "<circle cx='12' cy='12' r='9'/><path d='M12 7v5l3 2'/></svg>")
    pencil = ("<svg width='16' height='16' viewBox='0 0 16 16' aria-hidden='true'><path fill='currentColor' "
              "d='M11.3 1.3a1 1 0 0 1 1.4 0l2 2a1 1 0 0 1 0 1.4L6 13.4 2 14l.6-4 8.7-8.7zM4.4 10.6l-.3 1.3 1.3-.3 "
              "7.6-7.6-1-1-7.6 7.6z'/></svg>")
    close = ("<a class='x' role='button' aria-label='Close' title='Close'><svg width='16' height='16' viewBox='0 0 16 16' "
             "aria-hidden='true'><path d='M3 3l10 10M13 3L3 13' stroke='currentColor' stroke-width='1.6'/></svg></a>")
    nav = (f"<div class='cnav'><h3>Customize</h3>"
           f"<a class='cnavitem on' data-sec='bg'>{I_IMG}Background</a>"
           f"<a class='cnavitem' data-sec='start'>{I_START}Start page</a></div>")
    bg_sec = (f"<div class='csec on' data-sec='bg'><h2>Background</h2>{bg_toggle}"
              f"<div class='cgrid'>{big}</div>"
              f"<h4>LIVE WALLPAPERS</h4><div class='cgrid small'>{live}</div>"
              f"<h4>SOLID COLORS</h4><div class='cswatches'>{sws}</div>"
              f"<h4>GRADIENTS</h4><div class='cswatches'>{gsws}</div>"
              f"<h4>CHANGE WALLPAPER EVERY</h4><div class='civs'>{ivs}</div></div>")
    start_sec = (f"<div class='csec' data-sec='start'><h2>Start page</h2>{wx_toggle}"
                 "<p style='color:var(--muted);font-size:13px;margin:16px 2px'>"
                 "Tip: click the clock on the start page to switch between 24-hour and AM/PM.</p></div>")
    # No "Done" button: every choice (wallpaper, colour, interval) applies and is saved INSTANTLY — the page
    # reloads and reopens the panel (via #customize). So there is nothing to confirm; the panel just needs to
    # close. Close only on the X or Escape — NOT on an outside click, so a stray click on the page behind the
    # panel can't throw away the panel the user is working in.
    js = ("<script>(function(){var d=document.querySelector('details.cust');if(!d)return;"
          "if(location.hash==='#customize'){d.open=true;history.replaceState(null,'',location.pathname+location.search);}"
          "d.querySelectorAll('.cnavitem').forEach(function(it){it.addEventListener('click',function(e){e.preventDefault();"
          "var s=it.getAttribute('data-sec');"
          "d.querySelectorAll('.cnavitem').forEach(function(x){x.classList.toggle('on',x===it);});"
          "d.querySelectorAll('.csec').forEach(function(x){x.classList.toggle('on',x.getAttribute('data-sec')===s);});});});"
          "function leave(e){if(e)e.preventDefault();d.open=false;}"
          "d.querySelectorAll('.x').forEach(function(b){b.addEventListener('click',leave);});"
          "d.querySelector('.cmodal').addEventListener('click',function(e){e.stopPropagation();});"
          "document.addEventListener('keydown',function(e){if(e.key==='Escape')leave();});})();</script>")
    return (f"<details class='cust'><summary>{pencil}Customize</summary>"
            f"<div class='cmodal'>{nav}<div class='cbody'>{bg_sec}{start_sec}</div>{close}</div></details>{js}")


# ====================================================================== paper search results
def _search_form(q: str = "") -> str:
    return ("<form class='qform' action='wyrm://search' method='get'>"
            f"<input type='text' name='q' value='{escape(q, quote=True)}' placeholder='Search papers (arXiv + Semantic Scholar)'>"
            "<button>Search</button></form>")


def _engine_chips(q: str) -> str:
    chips = "".join(f"<a class='chip' href='{escape(e.url(q) if q else e.home, quote=True)}'>{escape(e.name)}</a>"
                    for k, e in engines.ENGINES.items() if k != "r")
    return f"<div class='chips'><span class='meta'>Also search on</span>{chips}</div>"


def _status_tag(status):
    return {"saved": "<span class='tag'>Saved</span>", "read": "<span class='tag'>Read</span>"}.get(status, "")


def _paper_card(p: dict, status: str | None) -> str:
    authors = p.get("authors") or []
    a = ", ".join(authors[:4]) + (" et al." if len(authors) > 4 else "")
    bits = [escape(a)] if a else []
    if p.get("year"):
        bits.append(str(p["year"]))
    if p.get("venue"):
        bits.append(escape(p["venue"]))
    if p.get("citations") is not None:
        bits.append(f"{p['citations']:,} citations")
    srcs = "".join(f"<span class='src'>{escape(s)}</span>" for s in p.get("sources", []))
    tldr = f"<p class='tldr'><b>TL;DR</b> {escape(p['tldr'])}</p>" if p.get("tldr") else ""
    abstract = f"<p class='abs'>{escape(p['abstract'])}</p>" if p.get("abstract") and not p.get("tldr") else ""
    links = []
    if p.get("url"):
        links.append(f"<a href='{escape(p['url'], quote=True)}'>Open</a>")
    if p.get("pdf"):
        links.append(f"<a href='{escape(p['pdf'], quote=True)}'>PDF</a>")
    return (f"<div class='card'><h3><a href='{escape(p.get('url') or '#', quote=True)}'>{escape(p.get('title', ''))}</a>"
            f"{_status_tag(status)}</h3><div class='meta'>{' · '.join(bits)} {srcs}</div>{tldr}{abstract}"
            f"<div class='links'>{''.join(links)}</div></div>")


def render_results(query: str, data: dict, status_map: dict[str, str]) -> str:
    results = data.get("results") or []
    errors = "".join(f"<p class='err'>{escape(e)}</p>" for e in data.get("errors") or [])
    known = sum(1 for p in results if p["key"] in status_map)
    summary = (f"<p class='meta' style='margin:24px 0 16px'>{len(results)} results · {known} already in your reading "
               "history · results found by both sources are ranked first</p>")
    cards = "".join(_paper_card(p, status_map.get(p["key"])) for p in results) or "<p class='meta'>No results.</p>"
    return _page(f"{query} - Papers", _search_form(query) + _engine_chips(query) + errors + summary + cards)


def render_message(title: str, msg: str) -> str:
    return _page(title, f"{_search_form()}<p class='err'>{escape(msg)}</p>")


# ====================================================================== HackPi Security Search
SEC_CSS = """
.kind{display:inline-block;font-size:12px;padding:2px 10px;border-radius:12px;background:var(--layer2);margin:24px 0 8px}
h1.q{font-size:32px;font-weight:300;margin:0 0 4px;word-break:break-all}
.lede{color:var(--muted);margin:0 0 24px;font-size:14px}
.pivots{display:flex;flex-wrap:wrap;gap:1px;background:var(--line);border:1px solid var(--line);margin:0 0 8px}
.pivots a{flex:1 1 170px;background:var(--bg);color:var(--fg);padding:12px 16px;font-size:14px;display:flex;
          justify-content:space-between;gap:8px}
.pivots a:hover{background:var(--hover);text-decoration:none}
.pivots a span{color:var(--link)}
table{width:100%;border-collapse:collapse;margin:8px 0 0;font-size:14px}
th{background:var(--layer2);text-align:left;font-weight:600;padding:12px 16px;font-size:14px}
td{background:var(--layer);border-bottom:1px solid var(--line);padding:12px 16px;vertical-align:top}
tr:hover td{background:var(--hover)}
td.id{white-space:nowrap;font-family:'IBM Plex Mono',monospace;font-size:13px}
td .sum{color:var(--muted);font-size:13px;margin-top:4px;display:-webkit-box;-webkit-line-clamp:2;-webkit-box-orient:vertical;overflow:hidden}
.kev{display:inline-block;font-size:12px;padding:1px 8px;border-radius:12px;background:#da1e28;color:#fff;margin-top:4px;white-space:nowrap}
.sev{display:inline-block;font-size:12px;padding:1px 8px;border-radius:12px;color:#fff;white-space:nowrap}
.bar{height:8px;background:var(--layer2);width:96px;margin-top:6px}.bar i{display:block;height:8px;background:#ff832b}
.num{font-family:'IBM Plex Mono',monospace;font-size:13px;white-space:nowrap}
.card2{background:var(--layer);padding:16px;margin:0 0 1px;display:grid;grid-template-columns:160px 1fr;gap:8px 24px}
.card2 dt{color:var(--muted);font-size:12px;letter-spacing:.32px} .card2 dd{margin:0;font-family:'IBM Plex Mono',monospace;font-size:13px}
.note{font-size:12px;color:var(--helper);margin:8px 0 0;letter-spacing:.32px}
.loading{color:var(--muted)}
"""
SEV_BG = {"critical": "#da1e28", "high": "#ff832b", "medium": "#b28600", "low": "#4589ff"}
KIND_LABEL = {"cve": "CVE", "cwe": "Weakness (CWE)", "attack": "ATT&CK technique", "ip": "IP address",
              "domain": "Domain", "hash": "File hash", "keyword": "Keyword"}


def _sec_form(q: str = "") -> str:
    return ("<form class='qform' action='wyrm://sec' method='get'>"
            f"<input type='text' name='q' value='{escape(q, quote=True)}' placeholder='CVE, product, IP, domain, hash, CWE, ATT&amp;CK ID…'>"
            "<button>Search</button></form>")


def _cve_table(cves: list[dict]) -> str:
    rows = []
    for c in cves[:40]:
        sev = c.get("severity") or ""
        score = f"<span class='sev' style='background:{SEV_BG.get(sev, '#6f6f6f')}'>{c['score']} {sev.title()}</span>" \
            if c.get("score") is not None else "<span class='meta'>n/a</span>"
        ep = c.get("epss")
        epss = (f"<span class='num'>{ep * 100:.1f}%</span><div class='bar'><i style='width:{max(2, ep * 100):.0f}%'></i></div>"
                f"<div class='meta'>top {100 - (c.get('percentile') or 0) * 100:.1f}%</div>") if ep is not None else "<span class='meta'>n/a</span>"
        kev = ""
        if c.get("kev"):
            k = c["kev"]
            ransom = " · ransomware" if (k.get("knownRansomwareCampaignUse") or "").lower() == "known" else ""
            kev = f"<div><span class='kev'>Exploited in the wild{ransom}</span></div><div class='meta'>KEV since {escape(k.get('dateAdded', ''))}</div>"
        ex = "".join(f" <a href='{escape(u, quote=True)}'>exploit ref</a>" for u in c.get("exploit_refs", [])[:2])
        summary = escape(c.get("summary") or (c["kev"] or {}).get("vulnerabilityName", "") if c.get("kev") else c.get("summary") or "")
        rows.append(
            f"<tr><td class='id'><a href='https://nvd.nist.gov/vuln/detail/{c['id']}'>{c['id']}</a>"
            f"<div class='meta'>{escape(c.get('published', ''))}</div></td>"
            f"<td>{kev}<div class='sum'>{summary}</div><div class='meta'>{escape(' '.join(c.get('cwes', [])))}{ex}"
            f" · <a href='https://github.com/search?q={c['id']}&type=repositories&s=updated'>PoC search</a></div></td>"
            f"<td>{epss}</td><td>{score}</td></tr>")
    return ("<table><tr><th>CVE</th><th>Summary</th><th>Exploit likelihood (EPSS)</th><th>CVSS</th></tr>"
            + "".join(rows) + "</table>"
            "<p class='note'>Ranked by: known exploited (CISA KEV) → EPSS 30-day exploit probability → CVSS. "
            "EPSS: Jacobs et al., Digital Threats 2021.</p>")


def render_sec(data: dict) -> str:
    q, kind = data["query"], data["kind"]
    errors = "".join(f"<p class='err'>{escape(e)}</p>" for e in data.get("errors") or [])
    piv = "".join(f"<a href='{escape(u, quote=True)}'>{escape(n)}<span>→</span></a>" for n, u in data["pivots"])
    parts = [_sec_form(q), f"<span class='kind'>{KIND_LABEL.get(kind, kind)}</span>", f"<h1 class='q'>{escape(q)}</h1>"]
    cves = data.get("cves") or []
    if kind == "cve" and cves:
        c = cves[0]
        state = "is <b>known to be exploited in the wild</b> (CISA KEV)" if c.get("kev") else "is not in the CISA KEV catalog"
        ep = f"{c['epss'] * 100:.1f}% probability of exploitation in the next 30 days" if c.get("epss") is not None else "no EPSS score"
        parts.append(f"<p class='lede'>{escape(c['id'])} {state}; {ep}.</p>")
        if c.get("kev"):
            k = c["kev"]
            parts.append("<dl class='card2'>"
                         f"<dt>Vendor / product</dt><dd>{escape(k.get('vendorProject', ''))} {escape(k.get('product', ''))}</dd>"
                         f"<dt>Required action</dt><dd>{escape(k.get('requiredAction', ''))}</dd>"
                         f"<dt>Due date (US federal)</dt><dd>{escape(k.get('dueDate', ''))}</dd></dl>")
        if c.get("vector"):
            parts.append(f"<p class='meta mono'>{escape(c['vector'])}</p>")
    elif kind == "ip":
        card = data.get("card") or {}
        if card.get("not_found"):
            parts.append("<p class='lede'>Shodan InternetDB has no data for this IP (no open ports seen recently).</p>")
        else:
            dl = "".join(f"<dt>{label}</dt><dd>{escape(', '.join(map(str, card.get(key) or [])) or '-')}</dd>"
                         for label, key in (("Open ports", "ports"), ("Hostnames", "hostnames"), ("Tags", "tags"),
                                            ("CPEs", "cpes")))
            parts.append(f"<p class='lede'>Passive data from Shodan InternetDB (no packets sent to the host).</p><dl class='card2'>{dl}</dl>")
    elif kind == "keyword":
        known = sum(1 for c in cves if c.get("kev"))
        parts.append(f"<p class='lede'>{len(cves)} vulnerabilities from NVD, {known} known exploited. "
                     f"{len(data.get('kev') or [])} matching entries in CISA KEV.</p>")
    elif kind in ("domain", "hash", "attack", "cwe"):
        lede = {"domain": "Recon pivots for this domain. Only test it if it's in an authorized scope.",
                "hash": "Look the sample up in malware intelligence sources.",
                "attack": "MITRE ATT&CK technique: detection and emulation resources.",
                "cwe": "Weakness class: definitions, guidance, and the most critical recent CVEs in this class."}[kind]
        parts.append(f"<p class='lede'>{lede}</p>")
    parts.append(errors)
    parts.append(f"<section><h2>Go deeper</h2><div class='pivots'>{piv}</div></section>")
    kev_rows = data.get("kev") or []
    if kev_rows:
        rows = "".join(
            f"<tr><td class='id'><a href='wyrm://sec?q={k['cveID']}'>{k['cveID']}</a><div class='meta'>{escape(k.get('dateAdded', ''))}</div></td>"
            f"<td>{escape(k.get('vendorProject', ''))} {escape(k.get('product', ''))}<div class='sum'>{escape(k.get('vulnerabilityName', ''))}</div></td>"
            f"<td>{'<span class=kev>ransomware</span>' if (k.get('knownRansomwareCampaignUse') or '').lower() == 'known' else ''}</td></tr>"
            for k in kev_rows)
        parts.append("<section><h2>Known exploited in the wild (CISA KEV)</h2><table><tr><th>CVE</th><th>Product</th>"
                     f"<th></th></tr>{rows}</table></section>")
    if cves and not (kind == "cve" and len(cves) == 1):
        title = {"ip": "Vulnerabilities reported for this host", "cwe": "Critical CVEs in this weakness class"}.get(kind, "Vulnerabilities")
        parts.append(f"<section><h2>{title}</h2>{_cve_table(cves)}</section>")
    elif kind == "cve" and cves:
        parts.append(f"<section><h2>Details</h2>{_cve_table(cves)}</section>")
    return _page(f"{q} - Security Search", "".join(parts), SEC_CSS)


# ====================================================================== error pages
ERROR_CSS = """
main.errp{max-width:720px;padding-top:12vh}
.ico{width:64px;height:64px;margin:0 0 32px;color:var(--muted)}
.ico .w1,.ico .w2,.ico .w3{animation:pulse 1.8s ease-in-out infinite}
.ico .w2{animation-delay:.2s}.ico .w3{animation-delay:.4s}
@keyframes pulse{0%,100%{opacity:.15}50%{opacity:1}}
.ico.float{animation:float 3s ease-in-out infinite}
@keyframes float{0%,100%{transform:translateY(0)}50%{transform:translateY(-6px)}}
h1.e{font-size:42px;font-weight:300;line-height:1.19;margin:0 0 16px}
.lead{font-size:16px;line-height:1.5;color:var(--fg);margin:0 0 16px}
ul{color:var(--muted);padding-left:20px;margin:0 0 32px;line-height:1.7}
.code{font-family:'IBM Plex Mono',monospace;font-size:12px;color:var(--helper);background:var(--layer);padding:12px 16px;
      margin:0 0 32px;word-break:break-all}
.actions{display:flex;gap:1px}
.btn{display:inline-flex;align-items:center;height:48px;padding:0 64px 0 16px;background:var(--btn);color:#fff}
.btn:hover{background:var(--btn-hover);text-decoration:none}
.btn.ghost{background:transparent;color:var(--link);padding:0 16px}
.btn.ghost:hover{background:var(--hover)}
.fade{animation:in .24s cubic-bezier(0,0,.38,.9) both}@keyframes in{from{opacity:0;transform:translateY(8px)}}
"""
STROKE = "fill='none' stroke='currentColor' stroke-width='1.2' stroke-linecap='square'"
WIFI_SVG = (f"<svg class='ico' viewBox='0 0 24 24' {STROKE}><path class='w3' d='M2 8.5a15 15 0 0 1 20 0'/>"
            "<path class='w2' d='M5 12a10 10 0 0 1 14 0'/><path class='w1' d='M8.5 15.5a5 5 0 0 1 7 0'/>"
            "<circle cx='12' cy='19' r='1' fill='currentColor'/><path d='M3 3l18 18' stroke='var(--error)'/></svg>")
SITE_SVG = (f"<svg class='ico float' viewBox='0 0 24 24' {STROKE}><rect x='3' y='4' width='18' height='14'/><path d='M3 8h18'/>"
            "<path d='M9.5 11.5l5 4M14.5 11.5l-5 4' stroke='var(--error)'/></svg>")
SHIELD_SVG = (f"<svg class='ico float' viewBox='0 0 24 24' {STROKE}><path d='M12 3l8 3v6c0 5-3.5 8-8 9-4.5-1-8-4-8-9V6z'/>"
              "<path d='M9 9l6 6M15 9l-6 6' stroke='#ff832b'/></svg>")


THREAT_CSS = ERROR_CSS + """
main.errp.danger h1.e{color:var(--error)}
.reasons{list-style:none;padding:0;margin:0 0 32px;color:var(--fg)}
.reasons li{background:var(--layer);border-left:3px solid var(--error);padding:12px 16px;margin-bottom:1px}
.btn.danger{background:transparent;color:var(--error);padding:0 16px}
.btn.danger:hover{background:var(--hover)}
"""
BIOHAZARD_SVG = (f"<svg class='ico float' viewBox='0 0 24 24' {STROKE} style='color:var(--error)'>"
                 "<path d='M12 3l9.5 17h-19z'/><path d='M12 10v4'/><circle cx='12' cy='17' r='.6' fill='currentColor'/></svg>")


def render_threat(url: str, category: str, verdict: dict) -> str:
    """Interstitial for navigations blocked by threat lists or the smart link check."""
    from urllib.parse import quote
    host = urlparse(url).hostname or url
    title, lead = {
        "malware": ("Dangerous site blocked", f"<b>{escape(host)}</b> is known to distribute malware. Visiting it could "
                    "infect your computer or steal your data."),
        "phishing": ("Phishing site blocked", f"<b>{escape(host)}</b> is a reported phishing site built to steal "
                     "passwords, payment details or crypto wallets."),
        "suspicious": (("This link looks dangerous" if (verdict or {}).get("score", 0) >= 70
                        else "Check this link before continuing"),
                       f"<b>{escape(host)}</b> has warning signs of a fake or phishing site. "
                       "Smart Link Check paused it so you can decide."),
        "ads": ("Ad / malvertising link blocked", f"<b>{escape(host)}</b> is an ad server, a common source of malvertising."),
        "trackers": ("Tracker blocked", f"<b>{escape(host)}</b> is a tracking domain."),
    }.get(category, ("Blocked", escape(host)))
    reasons = "".join(f"<li>{escape(r)}</li>" for r in (verdict or {}).get("reasons", [])) or "<li>Listed by a threat feed</li>"
    allow = f"wyrm://allow?action=allow-threat&host={quote(host)}&url={quote(url, safe='')}"
    body = (f"<div class='fade'>{BIOHAZARD_SVG}<h1 class='e'>{title}</h1><p class='lead'>{lead}</p>"
            f"<ul class='reasons'>{reasons}</ul><p class='code'>{escape(url)}</p>"
            "<div class='actions'><a class='btn' href='javascript:history.length>1?history.back():location.replace(\"wyrm://home\")'>"
            "Back to safety</a>"
            f"<a class='btn danger' href='{escape(allow, quote=True)}'>I understand the risk, continue</a></div></div>")
    return _page(title, body, THREAT_CSS, "errp danger")


def render_https_unavailable(url: str) -> str:
    from urllib.parse import quote
    host = urlparse(url).hostname or url
    allow = f"wyrm://allow?action=allow-http&host={quote(host)}&url={quote(url, safe='')}"
    body = (f"<div class='fade'>{SHIELD_SVG}<h1 class='e'>Secure connection not available</h1>"
            f"<p class='lead'><b>{escape(host)}</b> doesn't support HTTPS. HTTPS-Only mode keeps every connection "
            "encrypted, so the page wasn't loaded over plain HTTP.</p>"
            "<ul><li>On HTTP, anyone on the network can read and change what you send and receive</li>"
            "<li>Never enter passwords or personal details on this site over HTTP</li></ul>"
            "<div class='actions'><a class='btn' href='javascript:history.back()'>Go back</a>"
            f"<a class='btn ghost' href='{escape(allow, quote=True)}'>Continue to HTTP site (not encrypted)</a></div></div>")
    return _page("Secure connection not available", body, ERROR_CSS, "errp")


def render_error(url: str, error: str, code: int, offline: bool, engagement: str | None = None) -> str:
    host = urlparse(url).hostname or url
    if code == -20:
        icon, title = SHIELD_SVG, "Blocked: out of scope"
        lead = (f"<b>{escape(host)}</b> is not in the scope of engagement <b>{escape(engagement or '')}</b>, "
                "and strict mode is on.")
        tips = ["Add the host to the engagement scope if you're authorized to test it",
                "Or turn strict mode off to only flag out-of-scope requests"]
    elif offline:
        icon, title = WIFI_SVG, "No internet connection"
        lead = "Wyrm can't reach the internet right now."
        tips = ["Check your network cable, modem and router", "Reconnect to Wi-Fi",
                "Check that your proxy (Burp/ZAP) is running, if one is configured",
                "This page reloads automatically when you're back online"]
    elif code in (-105, -137):
        icon, title = SITE_SVG, "This site can't be reached"
        lead = f"The server address for <b>{escape(host)}</b> could not be found."
        tips = ["Check the spelling of the address", "The host may only resolve on an internal network or VPN"]
    elif -299 <= code <= -200:
        icon, title = SITE_SVG, "Certificate problem"
        lead = f"The TLS certificate for <b>{escape(host)}</b> could not be verified."
        tips = ["The site may be misconfigured, or traffic is being intercepted",
                "Using Burp or ZAP? Turn on 'Trust the proxy's CA' in Settings"]
    else:
        icon, title = SITE_SVG, "This site can't be reached"
        lead = f"<b>{escape(host)}</b> took too long to respond or refused the connection."
        tips = ["Check your connection", "Check proxy and firewall settings", "Try again in a moment"]
    items = "".join(f"<li>{t}</li>" for t in tips)
    search = engines.ENGINES[engines.DEFAULT_ENGINE].url(host)
    body = (f"<div class='fade'>{icon}<h1 class='e'>{title}</h1><p class='lead'>{lead}</p><ul>{items}</ul>"
            f"<p class='code'>{escape(error or 'Error')} ({code}) · {escape(url)}</p>"
            f"<div class='actions'><a class='btn' href='{escape(url, quote=True)}'>Try again</a>"
            f"<a class='btn ghost' href='{escape(search, quote=True)}'>Search for {escape(host)}</a></div></div>")
    return _page(title, body, ERROR_CSS, "errp")


# ====================================================================== built-in user guide (wyrm://help)
HELP_CSS = """
main.help{max-width:1080px;display:grid;grid-template-columns:220px 1fr;gap:40px;align-items:start}
.help nav{position:sticky;top:24px;font-size:13px}
.help nav b{display:block;font-size:12px;color:var(--muted);letter-spacing:.3px;margin:0 0 8px}
.help nav a{display:block;padding:6px 10px;color:var(--fg);border-left:2px solid var(--line)}
.help nav a:hover{text-decoration:none;background:var(--hover);border-left-color:var(--btn)}
.help h1{font-size:30px;font-weight:300;margin:0 0 6px}
.help .lead{color:var(--muted);font-size:15px;margin:0 0 28px;line-height:1.6}
.help section{padding:8px 0 22px;border-top:1px solid var(--line)}
.help section:first-of-type{border-top:0}
.help h2{font-size:20px;font-weight:600;margin:18px 0 10px;scroll-margin-top:16px}
.help h3{font-size:14px;font-weight:600;margin:16px 0 6px}
.help p,.help li{font-size:14px;line-height:1.65}
.help ul,.help ol{padding-left:22px;margin:6px 0}
.help kbd{display:inline-block;font-size:12px;padding:1px 7px;border:1px solid var(--strong);border-bottom-width:2px;
  border-radius:4px;background:var(--layer);color:var(--fg);white-space:nowrap}
.help table{border-collapse:collapse;width:100%;font-size:14px;margin:8px 0}
.help td{padding:8px 10px;border-bottom:1px solid var(--line);vertical-align:top}
.help td:first-child{white-space:nowrap;width:1%}
.help .note{background:var(--layer);border-left:3px solid var(--btn);padding:12px 16px;margin:12px 0;font-size:14px;line-height:1.6}
.help .warn{border-left-color:var(--error)}
.help pre{background:var(--layer);padding:12px 16px;overflow:auto;font-size:13px}
.help .top{font-size:12px}
@media (max-width:820px){
  main.help{grid-template-columns:1fr;gap:8px;padding-left:20px;padding-right:20px}
  .help nav{position:static;display:flex;flex-wrap:wrap;gap:6px;margin-bottom:12px}
  .help nav b{flex-basis:100%}
  .help nav a{border:1px solid var(--line);padding:4px 10px}
  .help td:first-child{white-space:normal}
}
"""


def render_welcome() -> str:
    """First-run welcome screen: a quick intro to Wyrm's main tools, shown once after install."""
    from pathlib import Path
    try:
        logo = (Path(__file__).parent / "assets" / "icon.svg").read_text(encoding="utf-8")
        logo = logo[logo.index("<svg"):].replace("<svg", "<svg class='wlogo'", 1)
    except (OSError, ValueError):
        logo = ""
    feats = [
        ("Security panel", "Scan pages, map a site, run the built-in ProjectDiscovery tools, Intruder, Repeater "
                           "and the Decoder/Comparer/Sequencer — press the shield in the toolbar. Switch between the "
                           "<b>🔴 Red</b> (offense) and <b>🔵 Blue</b> (defense — hardening report &amp; asset "
                           "watch) workspaces with the team pill in the tab strip."),
        ("Intercept &amp; OOB", "Hold and edit requests (Ctrl+Alt+I), and catch blind-vuln callbacks with the "
                               "OOB Interactions listener."),
        ("Technologies &amp; JS recon", "See what a site is built with (versions + CVE links), scan the whole "
                                       "detected stack for known CVEs at once — ranked by CISA KEV, EPSS and CVSS, with "
                                       "the trending (exploited-right-now) ones pulled to the top — pull endpoints "
                                       "and leaked secrets from its scripts, run a <b>Client-side scan</b> of the "
                                       "live DOM (DOM-XSS flows, postMessage, prototype pollution, CSPT), and see your "
                                       "<b>OWASP Top 10 coverage</b> for the target — in Overview."),
        ("Private &amp; Tor windows", "Open a private window (Ctrl+Shift+N) or a Tor window for anonymous browsing."),
        ("Shields &amp; location", "Ads, trackers, malware and fingerprinting are blocked by default. Hide or spoof "
                                  "your location in Settings → Location."),
        ("Make it yours", "Set an image or video background and a theme (Venom, the emerald default, plus Hacker) from Customize on the "
                          "start page."),
    ]
    from . import i18n
    cards = "".join(f"<div class='wcard'><h3>{t}</h3><p>{d}</p></div>" for t, d in feats)
    # First-run language chooser — a Khmer (or other) user can pick their language right away.
    langs = i18n.available_languages()
    cur = i18n.current()
    chooser = ""
    if len(langs) > 1:
        items = " · ".join(
            (f"<b>{escape(i18n.display_name(c))}</b>" if c == cur else
             f"<a href='wyrm://setlang?v={escape(c, quote=True)}&amp;to=welcome'>{escape(i18n.display_name(c))}</a>")
            for c in langs)
        chooser = f"<div class='wlang'>{items}</div>"
    body = (f"{chooser}{logo}<h1>Welcome to <b>Wyrm</b> Browser</h1>"
            f"<p class='wsub'>{escape(i18n.t('welcome.subtitle'))}</p>"
            f"<div class='wgrid'>{cards}</div>"
            f"<p class='wnote'>{escape(i18n.t('welcome.note'))}</p>"
            f"<div class='wact'><a class='wbtn' href='wyrm://home'>{escape(i18n.t('welcome.get_started'))}</a>"
            f"<a class='wlink' href='wyrm://help'>{escape(i18n.t('welcome.read_guide'))}</a></div>")
    css = """
main.welcome{max-width:860px;padding-top:6vh;text-align:center}
.wlogo{width:72px;height:72px;margin:0 auto 14px;display:block}
.welcome h1{font-size:30px;font-weight:300;margin:0}
.welcome h1 b{font-weight:600}
.wsub{color:var(--muted);font-size:15px;margin:10px 0 28px}
.wgrid{display:grid;grid-template-columns:repeat(3,1fr);gap:14px;text-align:left}
.wcard{background:var(--layer);border:1px solid var(--line);border-left:3px solid var(--btn);padding:18px}
.wcard h3{margin:0 0 6px;font-size:15px;color:var(--fg)}
.wcard p{margin:0;font-size:13px;color:var(--muted);line-height:1.55}
.wnote{color:var(--helper);font-size:12px;margin:26px 0 18px}
.wact{display:flex;gap:14px;justify-content:center;align-items:center}
.wbtn{background:var(--btn);color:#fff;font-weight:600;padding:12px 28px;font-size:15px}
.wbtn:hover{background:var(--btn-hover,#0353e9);text-decoration:none}
.wlink{color:var(--link);font-size:14px}
.wlang{font-size:13px;color:var(--muted);margin:0 0 18px}
.wlang a{color:var(--link)}
.wlang b{color:var(--fg);font-weight:600}
@media(max-width:720px){.wgrid{grid-template-columns:1fr 1fr}}
@media(max-width:520px){.wgrid{grid-template-columns:1fr}}
"""
    return _page("Welcome to Wyrm", body, css, "welcome")


SECURITY_SECTIONS = ("panel", "engage")   # live on the security tools page (wyrm://docs), not in the user guide


def _help_sections(mac: bool = False) -> list:
    """Every guide section as (id, title, html). Shortcuts are shown the way this OS spells them. The browsing
    ones make up 'How to use Wyrm' (wyrm://help); the Security panel and engagement ones open the security tools
    guide (wyrm://docs)."""
    mod, alt, sh = ("⌘", "⌥", "⇧") if mac else ("Ctrl", "Alt", "Shift")

    def k(*keys):
        return "+".join(f"<kbd>{escape(x)}</kbd>" for x in keys)
    sections = [
        ("start", "Getting started", f"""
<p>Wyrm is a privacy and security browser. Use it like any browser — and when you need it, the
<b>Security panel</b> gives you professional tools for <b>authorized</b> web security testing.</p>
<ol>
<li>Type a website, a search, or a security identifier in the <b>address bar</b> ({k(mod, "L")}) and press Enter.</li>
<li>Open a new tab with {k(mod, "T")}; close it with {k(mod, "W")}.</li>
<li>Click the <b>shield</b> button in the toolbar ({k(mod, sh, "S")}) to open the Security panel.</li>
<li>Everything else is in the <b>⋮ menu</b> at the right of the toolbar: Settings, themes, Tor window, updates and this guide.</li>
</ol>"""),
        ("search", "Searching", """
<p>The address bar understands more than web addresses:</p>
<table>
<tr><td><b>Website</b></td><td><code>example.com</code> — opens it (always over HTTPS when HTTPS-Only is on).</td></tr>
<tr><td><b>Search</b></td><td>Any words — searched with the engine chosen in the dropdown next to the address bar.</td></tr>
<tr><td><b>CVE / CWE / ATT&amp;CK</b></td><td><code>CVE-2021-44228</code>, <code>CWE-79</code>, <code>T1059</code> — go straight to the right intel page.</td></tr>
<tr><td><b>IP, domain, hash</b></td><td>Opens <b>Security Search</b>: reputation, related CVEs and recon pivots.</td></tr>
<tr><td><b>Bangs</b></td><td><code>!g</code> Google · <code>!ddg</code> DuckDuckGo · <code>!cve</code> NVD · <code>!edb</code> Exploit-DB ·
<code>!shodan</code> · <code>!crt</code> certificates · <code>!h1</code> HackerOne · <code>!r</code> Reddit — e.g. <code>!cve log4j</code></td></tr>
</table>
<p>Change the default engine with the dropdown beside the address bar. <b>Security Search</b> ranks vulnerabilities by
real-world risk: exploited in the wild (CISA KEV) first, then exploit probability (EPSS), then CVSS.</p>"""),
        ("tabs", "Tabs &amp; everyday browsing", f"""
<ul>
<li><b>Your tabs come back</b>: when you close Wyrm and open it again, the tabs you had open reopen (pinned tabs and
tab colours too). Prefer a clean start? Settings → General → <b>On startup</b> → <i>Start fresh with the home
page</i>, and previous tabs are never kept. Tor and private windows are never saved.</li>
<li><b>Reopen a closed tab</b> with {k(mod, sh, "T")}, or from ⋮ → History → <b>Recently closed</b>.</li>
<li><b>Right-click a tab</b> to pin it, mute it, or give it a <b>Tab color</b> to group related tabs.</li>
<li><b>Vertical tabs</b> and the <b>Bookmarks bar</b>: ⋮ → Layout. Bookmark the current page with {k(mod, "D")}.</li>
<li><b>Command palette</b> ({k(mod, "K")}): type to run any action, open any tool, or jump to an open tab or a
page from your history — e.g. <i>Copy all tab URLs</i>, <i>Copy page as Markdown link</i>,
<i>Add this site to engagement scope</i>.</li>
<li><b>Reader mode</b> ({k(mod, alt, "R")}): a clean article view with adjustable text size.
<b>Dark mode on websites</b>: ⋮ → Theme.</li>
<li><b>Picture in picture</b> ({k(mod, alt, "P")}, ⋮ → Tools, right-click a video or a tab): the video pops out into
a small floating window that stays on top while you browse or use other apps — drag it by its bar, resize it from
the corner, ▶/⏸ to play or pause (or Space), <i>Back to tab</i> to continue in the tab from the same moment, ✕
to close. Like Brave, the video plays in its own small player and the tab's copy pauses, so the tab stays a normal
page — scroll it, pick the next video, read comments — while the video keeps playing (YouTube, and any video
with a normal web address; it continues from the same second, signed in as you). A video that can't be reopened
on its own (some streaming players) moves into the floating window instead, with the page locked behind it.
While a tab plays sound, a picture-in-picture button appears
in the toolbar next to the address bar. On a page whose video is embedded from another site, the whole
page floats instead.</li>
<li><b>Background play</b>: YouTube keeps playing when you switch tabs, minimise the window or switch apps — handy
for music and talks. Turn it off in Settings → <i>Keep YouTube playing in the background</i>.</li>
<li><b>Video full screen</b>: a video's full-screen button (e.g. on YouTube) fills the screen; press Esc to exit.
Wyrm always shows which site went full screen, so a page can't pretend to be your browser.</li>
<li><b>Zoom</b>: the percentage next to the address bar shows the page zoom — click it to reset to 100%.</li>
<li><b>Site certificate</b>: click the lock in the address bar to see who issued it, its validity dates and
fingerprints.</li>
<li><b>Right-click a page</b> for quick security actions: <i>Scan this page (security)</i>,
<i>Send page to Repeater</i> and <i>Copy as cURL</i>. Select text first to <i>Decode selection (Decoder)</i>
or <i>Hash / identify selection (Hash)</i>.</li>
<li><b>Local files</b>: type a plain path (e.g. <code>C:\\folder\\image.png</code>) to open it.</li>
<li>Save a page with {k(mod, "S")}; see every shortcut with {k(mod, "/")}.</li>
</ul>"""),
        ("home", "The start page", """
<ul>
<li><b>Search box</b> and quick examples to try.</li>
<li><b>Tiles</b>: scan the current page, look up a CVE, recon a domain, open a Tor window, learn, find bug bounties.</li>
<li><b>Latest cybersecurity news</b> from trusted security news sites — shown while you are online, refreshed every 30 minutes.</li>
<li><b>Latest exploited vulnerabilities</b> from the CISA KEV catalog — click one for details.</li>
<li><b>Shortcuts</b>: add and remove your own sites (each shows the site's logo), and <b>Most visited</b> tiles
for the sites you open most (from your local history). A site appears there only after you've opened it on 3
different days in the last 90 days — browsing several pages of a site in one sitting doesn't count as more
visits. × on a tile hides that site.</li>
<li><b>Weather &amp; location</b>: the current air temperature where you are (the actual temperature, not
“feels like”). Wyrm finds you automatically, no typing: first your computer's location service (like Apple
Weather — on macOS it asks once, <i>Allow</i> it), else nearby Wi-Fi networks (looked up in the open BeaconDB
database; only network hardware addresses are sent, never names), and only as a last resort your internet
connection. It shows the temperature <b>measured</b> at the nearest official weather station (an
airport within 25 km) when there is a recent reading, otherwise a forecast estimate. It sits in a compact two-line card: the icon and temperature, then ➤ your city
(the arrow means it's your detected location) · the conditions, over <i>Feels like</i> and today's
<i>Low</i> ━●━ <i>High</i> bar, where the dot marks how warm it is now within today's range. Hover the temperature to see
where and when it was measured. It refreshes every 15 minutes and when your computer wakes from sleep. A city shown
with <b>≈</b> is only a guess from your internet connection (providers often route through their hub city — e.g.
Seoul). Click the city to choose how you're located: <b>Device location</b> (most accurate — follows your device
in real time and upgrades the moment you turn it on), <b>Internet location</b> (approximate, no permission needed),
or <b>a specific city</b> you type. On macOS, if device location is off or denied, use the <i>Open Location
Settings</i> button in that dialog and <i>Allow</i> Wyrm. Show or hide the weather and the location
separately in Customize → Start page.</li>
</ul>
<h3>Change the background</h3>
<p>Click <b>Customize</b> (bottom-right of the start page) and choose:</p>
<ul>
<li><b>Wyrm wallpapers</b> — cybersecurity &amp; technology photos. Under <b>Change wallpaper every</b>, pick 5 min,
15 min, 30 min, 1 hour, 6 hours or Daily. Reloading the page keeps the same photo until that time has passed.</li>
<li><b>Live weather</b> — the background matches the sky where you are right now: rain, snow, sun, clouds,
fog or a thunderstorm (it follows the weather on the start page). Clouds are drawn to look like real ones —
soft, sunlit on top and shaded underneath — and drift slowly across the sky.</li>
<li><b>Animated wallpapers</b> — <b>Wyrm</b> (our own: a hexagon grid and a large WYRM wordmark in your team colour —
blue for Blue team, red for Red team — with a soft glow drifting across) and <b>Wyrm light</b> (the same design on a
clean white backdrop, with the start-page text switched to dark so it stays readable), plus a hacker set:
<b>Matrix rain</b>, <b>Terminal</b> (scrolling commands with a blinking cursor), <b>Circuit board</b> (PCB traces
with travelling pulses), <b>Particle network</b> and <b>CRT glitch</b> (a broken-monitor look) — the hacker set
follows your team colour — and Aurora and Starfield. All are drawn by Wyrm and run offline. The animation holds
still for a moment while you scroll, so the page scrolls smoothly.</li>
<li><b>Upload from device</b> — your own JPG, PNG, WebP or GIF (up to 25 MB, kept only on this computer).</li>
<li><b>Gradients</b> — vibrant multi-colour and mesh gradients.</li>
<li><b>Colors</b> — eight color themes, or <b>No background</b> for the plain light/dark look.</li>
</ul>"""),
        ("shields", "Privacy &amp; Shields", """
<p>Shields are on by default and block <b>ads, trackers, malware, phishing and pop-ups</b>, remove YouTube ads,
strip tracking parameters from links and resist browser fingerprinting.</p>
<ul>
<li>See what was blocked on the current site in <b>Security panel → Shields</b>.</li>
<li>Turn Shields off <b>for one site</b> with <i>Shields up for this site</i> (useful if a site breaks, or to study its ads).</li>
<li><b>HTTPS-Only</b> upgrades every connection to HTTPS; if a site has no HTTPS you are asked before continuing.</li>
<li><b>Encrypted DNS</b> (DNS-over-HTTPS) hides which sites you look up — choose the provider in the Shields page.</li>
<li><b>Smart Link Check</b> pauses suspicious links and shows why. Right-click any link → <i>Check this link</i>.</li>
<li>Right-click a link → <i>Copy clean link</i> copies it without tracking parameters.</li>
<li><b>History</b>: ⋮ → History shows the pages you visited, by day — search it or remove entries.</li>
<li><b>Clear browsing data</b>: ⋮ → Clear browsing data… removes history, address-bar history, cookies and cached
files (choose which).</li>
<li><b>Extensions</b>: ⋮ → Extensions → Manage extensions… adds Chrome extensions (Manifest V3) from the Chrome
Web Store (paste the link), a .zip / .crx file or an unpacked folder. Switch each on or off, or remove it; an
extension's popup opens from ⋮ → Extensions. Extensions never run in private or Tor windows. Wyrm's engine
supports a subset of the Chrome extension APIs, so some extensions can't do their job here — in particular a
<b>VPN/proxy extension can't change your location</b> (the <code>proxy</code> API isn't available). When you add
an extension Wyrm tells you up front whether it's expected to work here, and after adding, the status in Manage
extensions shows <b>✓ On</b>, <b>Limited</b>, or a load error so you can tell whether it actually ran. To change
the IP/country a website sees, use a <b>native proxy</b> instead:
Settings → Network → Use an upstream proxy, pick <b>SOCKS5</b> (or HTTP) and enter your VPN/proxy provider's
endpoint — it routes the whole browser. A <b>Tor window</b> does the same in one click.</li>
<li><b>Chrome Web Store</b>: open an extension's page in Wyrm and click <b>Add to Wyrm Browser</b> in the bar that appears (the store's own “Add to Chrome” button only works in Google Chrome).</li>
</ul>"""),
        ("tor", "Tor windows", f"""
<p>⋮ → <b>New Tor window</b> ({k(mod, alt, "N")}) opens a purple window that routes all traffic through the Tor
network. Nothing from it is saved to disk. The first time, Wyrm downloads Tor from torproject.org and verifies it.</p>
<p>In a Tor window, ⋮ → <b>New Tor identity</b> gets a fresh circuit; <b>Disconnect Tor</b> closes the window.</p>"""),
        ("panel", "The Security panel", """
<p>Open it with the shield button. The sections on the left:</p>
<table>
<tr><td><b>Shields</b></td><td>What was blocked, and all protection settings.</td></tr>
<tr><td><b>Overview</b></td><td>A passive security grade for the open page: headers, CSP, TLS, cookies, technologies with known CVEs, secrets and endpoints in JavaScript.</td></tr>
<tr><td><b>Site map</b></td><td>The hosts and paths seen while you browse.</td></tr>
<tr><td><b>Recon</b></td><td>Subdomains (certificate logs), archived URLs (Wayback Machine), robots.txt, sitemap and security.txt, and <b>ProjectDiscovery Chaos</b>: search ~800 public bug-bounty programs by name or domain, then double-click a program to load its published subdomains.</td></tr>
<tr><td><b>Traffic</b></td><td>Every request the page makes, filterable. Can route through Burp Suite or ZAP (Settings → Network).</td></tr>
<tr><td><b>Scanner</b></td><td>Port scan (top 100 TCP ports; uses nmap if installed), CORS misconfiguration test (Chen et al., USENIX Security 2018) and clickjacking test with a framing proof-of-concept (Huang et al., USENIX Security 2012). Built-in advanced tools (no install needed): <b>TLS/SSL audit</b> (weak protocols &amp; ciphers, certificate &amp; HSTS checks), <b>Email spoofing posture</b> (SPF/DMARC/DKIM), <b>Subdomain takeover</b> (dangling CNAMEs), <b>Content discovery</b> (hidden paths; throttled &amp; capped) and <b>HTTP request smuggling</b> (CL.TE/TE.CL timing probe; suspected-only). Also runs the <b>ProjectDiscovery</b> tools (subfinder, dnsx, naabu, httpx, katana, nuclei, tlsx, asnmap, cdncheck, uncover, mapcidr, alterx), which ship inside Wyrm. Every tool is listed in the Tools picker; one that isn't available on this computer is shown marked <b>(not installed)</b> — select or run it and Wyrm tells you how to enable it. Type the target any way — a full URL like https://www.example.com/login works; each tool gets the form it needs. The tools keep themselves current: new versions daily and nuclei templates (new CVE checks) every 6 hours. Active checks only run on hosts in your engagement scope.</td></tr>
<tr><td><b>Audit</b></td><td>Active vulnerability scan of a single request (sent here from <b>Proxy</b> or <b>Repeater</b> → <i>Scan this request</i> / <i>Active scan</i>): reflected XSS, SQL injection, SSTI, path traversal, open redirect and CRLF, plus passive response checks. Results stream in and add to Findings. In-scope hosts only.</td></tr>
<tr><td><b>Intruder</b></td><td>Edit the request in a raw, Burp-style editor (method and URL on the first line, headers below), mark positions by selecting text and clicking <b>Add §</b> (wraps it in <code>§…§</code>, highlighted in amber — no need to type the symbol; <b>Clear §</b> removes them) and try one payload per line — or pick a built-in set (XSS, SQLi, SSTI/RCE, traversal, SSRF, and well-known WAF-bypass payloads). Click any result row to inspect the exact request and response inline, and <b>Add as finding</b> saves that proof-of-concept request+response into the report. In-scope targets only, with a rate limit and a request budget.</td></tr>
<tr><td><b>DOM Analysis</b></td><td>Passive scan of the page's scripts for DOM-XSS sources and sinks. Read-only — never runs payloads.</td></tr>
<tr><td><b>Tools</b></td><td>Decoder, JWT, Hash, Repeater, Match &amp; Replace, Comparer, Sequencer, <b>GraphQL</b> (introspection, field-suggestion recovery, batching/alias amplification, CSRF test, query-depth/complexity DoS probe), <b>API Authz</b> (BOLA/IDOR object-ID swaps, multi-session replay and mass-assignment from an imported OpenAPI/Postman/GraphQL spec), <b>Smuggle</b> (non-destructive CL.TE/TE.CL desync timing confirmation), <b>Cache Poison</b> (prove web cache poisoning via a cache-busted unkeyed-header canary — served-from-cache, not just reflected), <b>Cache Deception</b> (prove a private authenticated page is cached under a crafted path — marker leaked to a session-less fetch), <b>Host Header</b> (prove a spoofed Host reaches a sensitive sink — redirect, Set-Cookie or reset-link poisoning, ranked by severity), <b>CORS</b> (probe cross-origin trust with forged Origins — arbitrary site, null, your-domain-as-prefix, arbitrary subdomain, http downgrade — and classify ACAO/Allow-Credentials; reflected-with-credentials flagged critical), <b>Deserialize</b> (prove insecure deserialization → RCE with a benign OOB callback — crafts Python-pickle / node-serialize gadgets itself, hands you the ysoserial/phpggc/.NET command for the rest), <b>File → RCE</b> (chain a file-read/write primitive to RCE — reads the RCE-enabling secrets a working traversal unlocks, or a benign OOB-callback write proof), <b>SSTI</b> (confirm server-side template injection with an arithmetic differential across template syntaxes — product returns, literal does not — then fingerprint the engine and build a benign OOB RCE gadget for it), <b>XXE</b> (prove XML external-entity injection — a blind OOB callback when nothing is reflected, an in-band file read that matches the leaked file's signature and maps it to the access it unlocks, or the parameter-entity exfil DTD and XInclude/SVG variants; in-scope and non-destructive), <b>NoSQL</b> (prove MongoDB-style injection — swap a JSON string field for a query operator (<code>$ne</code>/<code>$gt</code>/<code>$regex</code>) and compare, build the no-password login-bypass bodies, and extract a hidden value character by character with <code>$regex</code> anchors; in-scope and non-destructive), <b>Open Redirect</b> (confirm an unvalidated redirect — fire bypass payloads carrying a canary host, then resolve <i>the browser's own way</i> where each response would send a victim; a destination of the canary host across the Location/Refresh header or a meta/JS body sink is a confirmed open redirect), <b>CSRF</b> (confirm a cross-site request forgery — paste the captured state-changing request, Wyrm weighs the defenses that would block a forgery (anti-CSRF token, a guard header a form can't set, a JSON content-type no form can produce, a SameSite cookie) and, when nothing blocks it, builds the one-click PoC: an auto-submitting HTML form or a credentialed fetch; copy, save or file it as a finding — nothing is sent from the tool), <b>CVE Exploits</b> (rank a CVE by KEV/EPSS/CVSS and pin the concrete public exploits — Exploit-DB refs and top GitHub PoCs, with a maturity label; lookup only, never runs them), <b>Password Spray</b> (lockout-aware credential spraying — one password across all accounts per round, scheduled under the target's lockout policy with a plan preview, judged against a known-failure baseline, halts on the first lockout signature; scope-gated and authorized-only), <b>Exploit</b> (scope-gated proof-of-impact — blind SQLi extraction &amp; SSRF reach) and AI Triage.</td></tr>
<tr><td><b>Proxy</b></td><td>Wyrm's intercepting HTTPS proxy. Full request/response history (with bodies) and full-text search; turn on <b>Intercept requests</b> to pause, edit or drop any request (XHR and API calls too) in the same raw Burp-style editor as Repeater, and <b>Intercept responses</b> to edit a response before the page sees it. Right-click a flow → Send to Repeater / Intruder / Session macro / Scan this request. HTTP/2 interception is available as an experimental toggle.</td></tr>
<tr><td><b>WebSocket</b></td><td>Live WebSocket frames over <code>wss://</code>; turn on <b>Intercept frames</b> to edit a frame's payload before it is sent, forward it unchanged, or drop it.</td></tr>
<tr><td><b>Workflows</b></td><td>Automation pipelines over live traffic — set/remove headers, regex find/replace in bodies, force a status — scoped to the URLs you choose.</td></tr>
<tr><td><b>Session / auth</b></td><td>A login macro that re-runs when a response looks logged-out (a 401/403 or a body pattern) and injects fresh session cookies, so long Scanner/Intruder runs don't die.</td></tr>
<tr><td><b>API &amp; WebSocket</b></td><td>Opt-in capture of fetch/XHR calls and WebSocket messages from the pages you browse — no proxy needed (read-only).</td></tr>
<tr><td><b>OOB Interactions</b></td><td>A Collaborator-style callback listener to confirm blind vulnerabilities (SSRF, blind XSS).</td></tr>
<tr><td><b>Add-ons</b></td><td>Install Python plugins that extend Wyrm — rewrite traffic, add their own tab, file findings (see ADDONS.md).</td></tr>
<tr><td><b>Findings</b></td><td>Your notes and issues; export a client-ready report as PDF, HTML, Markdown, JSON, CSV or SARIF.</td></tr>
</table>
<p>Step-by-step instructions for every tool are below on this page (also the <b>How to use</b> button at the top of each tool). To let an AI assistant help with an engagement, see <a href='wyrm://docs#ai-agents'>AI agents (MCP)</a>.</p>
<p><b>Proxy</b>, <b>WebSocket</b>, <b>Workflows</b> and <b>Session / auth</b> need the intercepting proxy turned on:
open <b>Proxy</b> and click <i>Turn on intercepting proxy</i> (it installs a local certificate and restarts Wyrm).</p>
<p>Drag the panel's edge to resize it, or drag its title to move it to the other side or float it.</p>"""),
        ("engage", "Engagements &amp; findings", f"""
<p>An <b>engagement</b> is a security test of a target you are authorized to test. Choose <b>New engagement…</b>
from the dropdown left of the address bar and enter the scope (domains). Each engagement has its own isolated
session (cookies, storage) and its own findings. An <b>IN SCOPE / OUT OF SCOPE</b> badge shows where you are.</p>
<p>One scope entry can cover a lot: <code>*.example.com</code> puts the domain <b>and every subdomain</b> in scope
(no need to list each host), and you can also use CIDR ranges, a middle wildcard like <code>api-*.example.com</code>,
and <code>!host</code> to exclude a host the wildcard would otherwise include.</p>
<p><b>Your open tabs stay open</b> when you create an engagement, switch to another one or go back to Personal —
nothing reloads or closes. Tabs you open afterwards use the active engagement's isolated session; for a fully clean
test, open the target in a new tab after switching. To add the site you're on to the scope, use
<i>Add this site to engagement scope</i> in the command palette ({k(mod, "K")}) — with no engagement yet, it opens
<b>New engagement</b> with the site already filled in.</p>
<p>Add a finding for the current page with the flag button ({k(mod, sh, "F")}). In <b>Findings</b>, select one and
click <b>Explain with AI</b> for a what/why/verify/fix write-up, or <b>Export report…</b> as a client-ready
<b>PDF</b> (one click) or as HTML, Markdown, JSON, CSV or SARIF. The PDF/HTML/Markdown reports open with a
confidential cover, an executive summary with a priority-findings rollup, scope, methodology and a severity-rating
key, then each finding with remediation (HTTP-exchange evidence shown as a reproducible proof of concept), and
close with a retest checklist. Switch back to <b>Personal</b> for normal browsing.</p>
<div class='note warn'><b>Only test systems you own or have explicit written permission to test.</b> Wyrm deliberately has
no unthrottled fuzzing, brute-forcing, credential stuffing or automated exploitation.</div>"""),
        ("modes", "Red team / Blue team, themes", """
<p>The chip at the top-left switches between <b>Blue team</b> (defensive) and <b>Red team</b> (offensive)
emphasis and accent color. ⋮ → <b>Theme</b> chooses <b>Venom</b> (the signature emerald look, default), Light, Dark, <b>Hacker</b> (pro dark) or Follow system. Every theme keeps the IBM Carbon
colours, IBM Plex type and focus rings, with slightly rounded corners on one scale: small controls 3px,
tabs, panels and the address bar 6px, large surfaces 8px.</p>"""),
        ("keys", "Keyboard shortcuts", f"""
<table>
<tr><td>{k(mod, "T")} / {k(mod, "W")}</td><td>New tab / close tab</td></tr>
<tr><td>{k(mod, sh, "T")}</td><td>Reopen closed tab</td></tr>
<tr><td>{k(mod, "Tab")} · {k(mod, "1")}…{k(mod, "9")}</td><td>Next tab · go to tab</td></tr>
<tr><td>{k(mod, "L")}</td><td>Address bar</td></tr>
<tr><td>{k(mod, "F")} · {k(mod, "G")}</td><td>Find in page · find next</td></tr>
<tr><td>{k("F5")} or {k(mod, "R")}</td><td>Reload</td></tr>
<tr><td>{k(mod, "+")} {k(mod, "-")} {k(mod, "0")}</td><td>Zoom in / out / reset</td></tr>
<tr><td>{k(mod, "P")}</td><td>Print</td></tr>
<tr><td>{k(mod, "S")}</td><td>Save page</td></tr>
<tr><td>{k(mod, alt, "R")}</td><td>Reader mode</td></tr>
<tr><td>{k(mod, alt, "P")}</td><td>Picture in picture (video)</td></tr>
<tr><td>{k(mod, "K")}</td><td>Command palette</td></tr>
<tr><td>{k(mod, "D")}</td><td>Bookmark this page</td></tr>
<tr><td>{k(mod, "N")}</td><td>New window</td></tr>
<tr><td>{k(mod, "/")}</td><td>All keyboard shortcuts</td></tr>
<tr><td>{k(mod, sh, "S")}</td><td>Security panel</td></tr>
<tr><td>{k(mod, "J")}</td><td>Downloads</td></tr>
<tr><td>{k(mod, alt, "I")}</td><td>Intercept requests (hold &amp; edit)</td></tr>
<tr><td>{k(mod, sh, "F")}</td><td>Add finding</td></tr>
<tr><td>{k(mod, alt, "N")}</td><td>New Tor window</td></tr>
<tr><td>{k(mod, ",")}</td><td>Settings</td></tr>
<tr><td>{k("F12")} · {k(mod, "U")}</td><td>Developer tools · view source</td></tr>
<tr><td>{k("F11")}</td><td>Full screen</td></tr>
<tr><td>{k(sh, "F11")}</td><td>Security panel full screen</td></tr>
<tr><td>{k("F1")}</td><td>This guide</td></tr>
<tr><td>{k(mod, "Y") if mac else k(mod, "H")}</td><td>History</td></tr>
<tr><td>{k(mod, sh, "N")}</td><td>New private window</td></tr>
<tr><td>{k(mod, sh, "Delete")}</td><td>Clear browsing data</td></tr>
</table>"""),
        ("trouble", "Install, updates &amp; troubleshooting", """
<ul>
<li><b>Updates</b>: Wyrm checks quietly at startup, every 30 minutes, and when you switch back to it. When a new version is
out, a blue
<b>Update</b> button appears at the top right of the toolbar — click it to download and install. You can also use
⋮ → <b>Check for updates…</b> any time. Routine updates download in the background and install when you restart;
your tabs reopen after an update restart. If a check can't reach the update server (no connection, or too many
checks from your network), Wyrm says so plainly and simply tries again later. Every download is checked
against its published checksum; if a newer build comes out while you're updating, Wyrm fetches that one
instead. Downloads <b>resume</b> after an interruption and an already-verified installer is <b>reused</b>, so
updates are quick even on flaky networks. On Windows the installer is kept in a dedicated per-user folder (not the
temp directory) and only unblocked after it verifies — this reduces spurious <b>Defender / SmartScreen</b> warnings
during an update.</li>
<li><b>Update reminder</b>: if an update has waited 2 days, Wyrm asks once — <i>Install and Relaunch</i>,
<i>Install on Quit</i> or <i>Don't Install</i> (it asks again in 2 days).</li>
<li><b>What's new</b> appears once after each update and lists only what changed in that update. Reopen it from
the command palette or ⋮ → About.</li>
<li><b>Freeze updates</b> (Settings → General) stops automatic downloads and installs — for demos and engagements.</li>
<li><b>Start-page temperature or city looks wrong</b>: hover the temperature to see where and when it was measured.
If the city has <b>≈</b> (or is wrong, e.g. on a VPN), Wyrm couldn't use your device location: on macOS open System
Settings → Privacy &amp; Security → Location Services and turn on <b>Wyrm Browser</b> (clicking the city offers a
shortcut), then <i>Detect my location</i>. On a VPN you can still <i>Choose a city instead</i>.</li>
<li><b>macOS asks for your Keychain password</b>: your AI keys and AI-agent token are kept in the macOS Keychain
(never in a plain file). Opening Settings no longer reads them; macOS may ask once after an update, only when a
feature actually uses a key (an AI request, <i>Test connection</i>, copying the MCP config). Choose
<b>Always Allow</b>. A saved key shows as <i>•••••••• saved</i>; type to replace it.</li>
<li><b>A site doesn't work</b>: turn off <i>Shields up for this site</i> in Security panel → Shields, then reload.</li>
<li><b>No news on the start page</b>: you are offline, or the news sites could not be reached — it appears automatically when you reconnect.</li>
<li><b>macOS says “damaged” or “can't be verified”</b> after installing: open Terminal and run the command below,
or go to System Settings → Privacy &amp; Security → <b>Open Anyway</b>.</li>
</ul>
<pre>xattr -dr com.apple.quarantine "/Applications/Wyrm Browser.app"</pre>
<ul><li><b>Windows SmartScreen</b>: click <b>More info → Run anyway</b>. Wyrm is not yet signed with a paid certificate.</li></ul>"""),
    ]
    return sections


GUIDE_LINK_CSS = """
.help .guide{display:flex;align-items:center;gap:16px;padding:16px 18px;margin:8px 0 18px;border:1px solid var(--line);
  border-left:3px solid var(--btn);border-radius:6px;background:var(--layer);color:var(--fg)}
.help .guide:hover{text-decoration:none;background:var(--hover)}
.help .guide .gi{display:flex;align-items:center;color:var(--btn)}
.help .guide .gi svg{width:26px;height:26px;display:block}
.help .guide b{display:block;font-size:15px;margin:0 0 2px}
.help .guide span{font-size:13px;color:var(--muted)}
.help .guide .go{margin-left:auto;font-size:13px;color:var(--link);white-space:nowrap}
"""

# Guide-card icon: the standard "help" glyph browsers use — a question mark in a circle (house line-art style,
# 24×24, currentColor, rounded strokes — never emoji). Both guide cards are "how to use" help, so both use it.
GUIDE_ICON_SECURITY = _ico("<circle cx='12' cy='12' r='9'/>"
                           "<path d='M9.4 9.3a2.7 2.7 0 1 1 3.9 2.5c-.8.5-1.3 1-1.3 1.9'/>"
                           "<circle cx='12' cy='16.6' r='0.6' fill='currentColor' stroke='none'/>")
GUIDE_ICON_WYRM = GUIDE_ICON_SECURITY


def _guide_link(href: str, title: str, text: str, icon: str = GUIDE_ICON_SECURITY) -> str:
    return (f"<a class='guide' href='{href}'><span class='gi' aria-hidden='true'>{icon}</span>"
            f"<span><b>{title}</b><span>{text}</span></span><span class='go'>Open →</span></a>")


SECURITY_GUIDE_LINK = _guide_link(
    "wyrm://docs", "How to use the security tools",
    "The Security panel, engagements &amp; findings, and step-by-step help for every tool — on its own page.")


def render_help(mac: bool = False) -> str:
    """wyrm://help — 'How to use Wyrm': everyday browsing, privacy, the start page, themes, every keyboard shortcut
    and troubleshooting. The security tools have their own guide (wyrm://docs), linked from here."""
    mod, sh = ("⌘", "⇧") if mac else ("Ctrl", "Shift")
    k = lambda *keys: "+".join(f"<kbd>{escape(x)}</kbd>" for x in keys)   # noqa: E731
    sections = [x for x in _help_sections(mac) if x[0] not in SECURITY_SECTIONS]
    i = next((n for n, x in enumerate(sections) if x[0] == "tor"), len(sections) - 1) + 1
    sections.insert(i, ("security", "Security tools", f"""
<p>The <b>Security panel</b> (the shield button, or {k(mod, sh, "S")}) holds Wyrm's tools for
<b>authorized</b> web security testing — recon, traffic, proxy, scanner, findings and more. They have their own
guide:</p>{SECURITY_GUIDE_LINK}
<p>Inside the panel, the <b>How to use</b> button at the top of each tool opens that tool's section of the guide.</p>"""))
    nav = "<b>ON THIS PAGE</b>" + "".join(f"<a href='#{sid}'>{title}</a>" for sid, title, _ in sections)
    nav += ("<b style='margin-top:18px'>MORE GUIDES</b><a href='wyrm://docs'>Security tools →</a>"
            "<a href='wyrm://roadmap'>Roadmap →</a><a href='wyrm://editions'>Editions →</a>")
    body = "".join(f"<section id='{sid}'><h2>{title}</h2>{html}</section>" for sid, title, html in sections)
    content = (f"<nav>{nav}</nav><div><h1>How to use Wyrm</h1>"
               "<p class='lead'>A quick guide to everyday browsing with Wyrm — privacy, the start page, tabs, themes "
               f"and every keyboard shortcut. Open it any time from ⋮ → <b>Help — how to use Wyrm</b> or with {k('F1')}.</p>"
               f"{SECURITY_GUIDE_LINK}"
               f"{body}<p class='top'><a href='#start'>Back to top</a> · <a href='wyrm://docs'>Security tools guide</a>"
               " · <a href='wyrm://home'>Start page</a></p>"
               "<p class='top'>Wyrm is made by <b>ByKh R&amp;D Group</b> — <a href='https://bykh.org'>bykh.org</a>"
               " · with <b>HackPi</b>, Ethical Hackers Group.</p></div>")
    return _page("How to use Wyrm", content, HELP_CSS + GUIDE_LINK_CSS, "help")


# ====================================================================== tool documentation (wyrm://docs)
DOCS_CSS = """
.help nav .grp{margin:14px 0 4px;padding:0 10px;font-size:11px;letter-spacing:.4px;color:var(--muted);font-weight:600}
.help nav a.sub{padding-left:24px;font-size:12px}
.help .meta{display:flex;flex-wrap:wrap;gap:8px;align-items:center;margin:0 0 10px}
.help .crumb{font-size:12px;color:var(--muted)}
.help .open{font-size:12px;padding:3px 10px;border:1px solid var(--strong);border-radius:4px}
.help .open:hover{text-decoration:none;background:var(--hover)}
.help .needs{background:var(--layer);border-left:3px solid var(--strong);padding:10px 14px;margin:10px 0;font-size:14px}
.help .tier{display:inline-block;font-size:11px;padding:1px 7px;border-radius:10px;border:1px solid var(--strong)}
.help code.blk{display:block;white-space:pre-wrap;word-break:break-all;background:var(--layer);padding:10px 12px;font-size:12px}
"""


def _docs_tool_section(name: str, d: dict, mac: bool) -> str:
    def keys(s: str) -> str:
        if mac:
            s = s.replace("<kbd>Ctrl</kbd>", "<kbd>⌘</kbd>").replace("<kbd>Alt</kbd>", "<kbd>⌥</kbd>") \
                 .replace("<kbd>Shift</kbd>", "<kbd>⇧</kbd>")
        return s
    parent = d.get("parent", "")
    q = f"t={quote(parent or name, safe='')}" + (f"&amp;s={quote(name, safe='')}" if parent else "")
    crumb = f"Security panel → {escape(parent)} → {escape(name)}" if parent else f"Security panel → {escape(name)}"
    out = [f"<section id='{d['slug']}'><h2>{escape(name)}</h2>",
           f"<div class='meta'><span class='crumb'>{crumb}</span>"
           f"<a class='open' href='wyrm://do?a=tool&amp;{q}'>Open this tool</a></div>",
           f"<p>{keys(d['summary'])}</p>"]
    if d.get("needs"):
        out.append(f"<div class='needs'><b>Before you start:</b> {keys(d['needs'])}</div>")
    out.append("<h3>How to use it</h3><ol>" + "".join(f"<li>{keys(s)}</li>" for s in d["steps"]) + "</ol>")
    if d.get("tips"):
        out.append("<h3>Tips</h3><ul>" + "".join(f"<li>{keys(s)}</li>" for s in d["tips"]) + "</ul>")
    if d.get("safety"):
        out.append(f"<div class='note warn'>{keys(d['safety'])}</div>")
    return "".join(out) + "</section>"


def _docs_ai_section() -> str:
    from .mcp.prompts import PROMPTS
    from .mcp.server import DEFAULT_PORT
    from .mcp.tools import build_tools
    url = f"http://127.0.0.1:{DEFAULT_PORT}/mcp"
    tier_txt = {"read": "Read", "probe": "Probe (in scope)", "draft": "Draft (you review)",
                "active": "Active (asks you each time)"}
    rows = "".join(f"<tr><td><code>{escape(t.name)}</code></td><td><span class='tier'>{tier_txt[t.tier]}</span></td>"
                   f"<td>{escape(t.description)}</td></tr>" for t in build_tools())
    prompts = "".join(f"<tr><td><code>{escape(p['name'])}</code></td><td>{escape(p['description'])}</td></tr>"
                      for p in PROMPTS)
    return f"""<section id='ai-agents'><h2>AI agents (MCP)</h2>
<div class='meta'><span class='crumb'>⋮ → Settings → AI agents</span></div>
<p>Wyrm includes a <b>Model Context Protocol (MCP)</b> server. MCP is an open standard, so it works with
<b>any AI model</b>: Claude, GPT, Gemini, Llama, Qwen, Mistral, DeepSeek or a model running locally. The model
connects through any MCP client (Claude Code, Claude Desktop, Cursor, VS Code, Windsurf, Gemini CLI, Continue,
Cline, or a local-model app with MCP support), and works <i>with</i> you on an authorized engagement: it reads what Wyrm captured, maps the attack surface, runs low-noise checks, verifies
issues with your approval and drafts findings. <b>Wyrm decides what the AI may do — not the model.</b></p>
<h3>What the AI is allowed to do</h3>
<table>
<tr><td><b>Read</b></td><td>Engagement and scope, in-scope tabs, proxy history (with hints such as
<i>object-id (IDOR?)</i>, <i>reflects input</i>, <i>verbose error</i>), site map, findings, page structure, plus
local helpers (decoder, JWT, hash ID, CVE lookup). No traffic to the target.</td></tr>
<tr><td><b>Probe</b></td><td>Light, passive requests to <b>in-scope hosts only</b>: page security grade,
robots/sitemap, CORS and clickjacking checks, opening a page; OSINT for in-scope domains (crt.sh, Wayback).
Rate-limited.</td></tr>
<tr><td><b>Draft</b></td><td>Findings saved as <b>[AI draft]</b> for you to accept or delete, and requests
pre-filled in Repeater for you to send. Nothing reaches the target.</td></tr>
<tr><td><b>Active</b></td><td>Off by default. When you tick <i>Allow active testing tools</i>, the AI may ask to
replay a request or run an Audit scan on an in-scope target. <b>Each call opens an approval dialog</b> showing
the request and the AI's reason; deny is always safe. Rate-limited, with a budget of 500 requests per session.</td></tr>
<tr><td><b>Never</b></td><td>Out-of-scope hosts, personal browsing (no engagement), Tor and private windows,
brute force, credential attacks, denial of service, destructive or data-stealing payloads.</td></tr>
</table>
<h3>Turn it on</h3>
<ol>
<li>Create or choose an engagement with a scope (dropdown left of the address bar). Without a scope the AI can't
see or test anything.</li>
<li>Open ⋮ → <b>Settings</b> → <b>AI agents</b> and tick <b>Let AI agents connect to Wyrm</b>.
Tick <b>Allow active testing tools</b> only if you want the AI to propose requests for your approval.</li>
<li>Click <b>Save</b>. The server listens on <code>{url}</code> on this computer only and requires the
<b>Access token</b> shown in Settings.</li>
<li>Connect your AI client with one of the <b>Copy…</b> buttons (below), then ask it to start, for example with
the <code>kickoff</code> prompt.</li>
</ol>
<h3>Connect a client</h3>
<p>Every client needs the same few parameters, whatever model it runs:</p>
<table>
<tr><td><b>Transport</b></td><td>Streamable HTTP (or stdio through the bridge below)</td></tr>
<tr><td><b>URL</b></td><td><code>{url}</code> (the port is set in Settings)</td></tr>
<tr><td><b>Header</b></td><td><code>Authorization: Bearer &lt;token&gt;</code> (the Access token from Settings)</td></tr>
</table>
<p><b>Claude Code</b> — click <i>Copy Claude Code command</i> and run it in a terminal:</p>
<code class='blk'>claude mcp add --transport http wyrm {url} --header "Authorization: Bearer &lt;token&gt;"</code>
<p><b>Cursor, VS Code, Windsurf, Gemini CLI and other clients that support remote/HTTP servers</b> — click <i>Copy JSON
config</i> and paste it into the client's MCP settings:</p>
<code class='blk'>{{"mcpServers": {{"wyrm": {{"type": "http", "url": "{url}",
  "headers": {{"Authorization": "Bearer &lt;token&gt;"}}}}}}}}</code>
<p><b>Claude Desktop and other stdio-only clients</b> — use Wyrm's own executable as a bridge (no extra software):</p>
<code class='blk'>{{"mcpServers": {{"wyrm": {{"command": "/Applications/Wyrm Browser.app/Contents/MacOS/Wyrm",
  "args": ["--mcp-stdio", "--token", "&lt;token&gt;"]}}}}}}</code>
<p>On Windows use the path to <code>Wyrm.exe</code>; from source use <code>python run.py --mcp-stdio --token …</code>.
If you have Node.js, <i>Copy stdio config</i> gives an equivalent <code>npx mcp-remote</code> setup.</p>
<p><b>Your own program, any model's API</b>: MCP is plain JSON-RPC, so any script can list Wyrm's tools
(<code>tools/list</code>), hand them to whichever model's API it calls (OpenAI, Gemini, Claude, Ollama…) and
run the tool calls the model picks with <code>tools/call</code>, using the URL and header above.</p>
<h3>Playbooks (MCP prompts)</h3>
<p>Your client lists these as prompts or slash commands. Each walks the AI through a sound testing workflow.</p>
<table>{prompts}</table>
<h3>Tools the AI gets</h3>
<table>{rows}</table>
<h3>Accountability</h3>
<ul>
<li>Every connection, tool call, approval and denial is written to <code>mcp-audit.jsonl</code> in Wyrm's data
folder, so you can show what the AI did during an engagement.</li>
<li>AI findings stay drafts until you edit them and remove the <b>[AI draft]</b> prefix. Verify before
reporting.</li>
<li><b>New token</b> in Settings disconnects every client immediately.</li>
</ul>
<div class='note warn'><b>You stay responsible for everything sent to a target.</b> Only enable AI agents for
engagements you are authorized to test, and read each approval request before clicking Approve.</div>
</section>"""


def render_docs(mac: bool = False) -> str:
    """wyrm://docs — how to use every Security-panel tool, plus the AI agents (MCP) guide."""
    from .docs import DOCS
    from .panels.toolnav import GROUPS, GROUPS_BLUE
    intro = [x for x in _help_sections(mac) if x[0] in SECURITY_SECTIONS]
    nav = ["<b>GET STARTED</b>"] + [f"<a href='#{sid}'>{title}</a>" for sid, title, _ in intro] + ["<b style='margin-top:14px'>TOOLS</b>"]
    body = [f"<section id='{sid}'><h2>{title}</h2>{html}</section>" for sid, title, html in intro]
    # Red groups, then any Blue-only groups (so the Defense workspace's tools are documented too, no duplicates).
    seen: set = set()
    for title, items in GROUPS + [g for g in GROUPS_BLUE if g[0] not in {t for t, _ in GROUPS}]:
        group = [n for n in items if n in DOCS and n not in seen]
        if not group:
            continue
        seen.update(group)
        nav.append(f"<div class='grp'>{escape(title)}</div>")
        for n in group:
            nav.append(f"<a href='#{DOCS[n]['slug']}'>{escape(n)}</a>")
            body.append(_docs_tool_section(n, DOCS[n], mac))
            for sub, d in DOCS.items():
                if d.get("parent") == n:
                    nav.append(f"<a class='sub' href='#{d['slug']}'>{escape(sub)}</a>")
                    body.append(_docs_tool_section(sub, d, mac))
    nav.append("<div class='grp'>AI</div><a href='#ai-agents'>AI agents (MCP)</a>")
    body.append(_docs_ai_section())
    nav.append("<b style='margin-top:18px'>MORE GUIDES</b><a href='wyrm://help'>How to use Wyrm →</a>"
               "<a href='wyrm://roadmap'>Roadmap →</a><a href='wyrm://editions'>Editions →</a>")
    back = _guide_link("wyrm://help", "How to use Wyrm",
                       "Everyday browsing, privacy, the start page, themes and every keyboard shortcut.",
                       GUIDE_ICON_WYRM)
    content = (f"<nav>{''.join(nav)}</nav><div id='top'><h1>How to use the security tools</h1>"
               "<p class='lead'>The Security panel, engagements and findings, and every tool step by step — for "
               "<b>authorized</b> testing only. Open a tool's section with the <b>How to use</b> button at the top "
               "of the tool, or from ⋮ → <b>Security tools guide</b>.</p>"
               f"{back}{''.join(body)}<p class='top'><a href='#top'>Back to top</a> · "
               "<a href='wyrm://help'>How to use Wyrm</a> · <a href='wyrm://home'>Start page</a></p></div>")
    return _page("How to use the security tools", content, HELP_CSS + DOCS_CSS + GUIDE_LINK_CSS, "help")


# ====================================================================== roadmap (wyrm://roadmap)
ROADMAP_CSS = """
main.road{max-width:860px}
.road h1{font-size:28px;font-weight:300;margin:0 0 6px}
.road .lead{color:var(--muted);font-size:14px;line-height:1.6;margin:0 0 22px;max-width:70ch}
.road .tally{display:flex;flex-wrap:wrap;gap:10px;margin:0 0 28px}
.road .tcard{flex:1;min-width:150px;border:1px solid var(--line);border-radius:10px;padding:12px 14px;background:var(--layer)}
.road .tcard .n{font-size:26px;font-weight:300;font-variant-numeric:tabular-nums;line-height:1}
.road .tcard .l{font-size:12px;color:var(--muted);margin-top:4px;letter-spacing:.3px;text-transform:uppercase}
.road .tcard.shipped{border-left:3px solid #24a148}
.road .tcard.review{border-left:3px solid #d2a106}
.road .tcard.planned{border-left:3px solid var(--muted)}
.road h2{font-size:14px;font-weight:600;letter-spacing:.3px;text-transform:uppercase;color:var(--muted);
  margin:30px 0 12px;border-bottom:1px solid var(--line);padding-bottom:6px}
.road .item{display:flex;gap:12px;padding:12px 0;border-bottom:1px solid var(--line)}
.road .item:last-child{border-bottom:none}
.road .badge{flex:none;align-self:flex-start;font-size:11px;font-weight:700;letter-spacing:.04em;text-transform:uppercase;
  border-radius:999px;padding:3px 10px;color:#fff;white-space:nowrap}
.road .badge.shipped{background:#24a148}
.road .badge.review{background:#d2a106;color:#161616}
.road .badge.planned{background:var(--muted)}
.road .itxt .nm{font-size:15px;font-weight:600;color:var(--fg)}
.road .itxt .ds{font-size:13px;color:var(--muted);line-height:1.55;margin-top:3px}
.road .foot{margin-top:34px;color:var(--muted);font-size:12px;border-top:1px solid var(--line);padding-top:14px}
"""

_ROADMAP_LABEL = {"shipped": "Shipped", "review": "In review", "planned": "Planned"}


def render_roadmap() -> str:
    """wyrm://roadmap — the development roadmap (ROADMAP.md) rendered with shipped / in-review / planned status."""
    from . import roadmap as rm
    data = rm.load()
    if not data:
        return render_message("Roadmap", "The roadmap isn't available in this build.")
    counts = data["counts"]
    tally = "".join(
        f"<div class='tcard {k}'><div class='n'>{counts.get(k, 0)}</div>"
        f"<div class='l'>{_ROADMAP_LABEL[k]}</div></div>" for k in rm.STATUS_ORDER)
    blocks = []
    for sec in data["sections"]:
        items = "".join(
            f"<div class='item'><span class='badge {it['status']}'>{_ROADMAP_LABEL[it['status']]}</span>"
            f"<div class='itxt'><div class='nm'>{escape(it['name'])}</div>"
            + (f"<div class='ds'>{escape(it['desc'])}</div>" if it["desc"] else "")
            + "</div></div>"
            for it in sec["items"])
        blocks.append(f"<h2>{escape(sec['name'])}</h2>{items}")
    lead = escape(data["intro"]) or ("What's shipped, what's in review, and what's planned next.")
    content = (
        f"<h1>{escape(data['title'] or 'Development roadmap')}</h1>"
        f"<p class='lead'>{lead}</p>"
        f"<div class='tally'>{tally}</div>"
        f"{''.join(blocks)}"
        "<p class='foot'>Shipped features are documented in the "
        "<a href='wyrm://docs'>Security tools guide</a> and the <a href='wyrm://help'>user guide</a>. "
        "Status reflects the roadmap bundled with this build.</p>")
    return _page("Wyrm roadmap", content, ROADMAP_CSS, "road")


# ====================================================================== editions (wyrm://editions)
EDITIONS_CSS = """
main.edi{max-width:900px}
.edi h1{font-size:28px;font-weight:300;margin:0 0 6px}
.edi .lead{color:var(--muted);font-size:14px;line-height:1.6;margin:0 0 24px;max-width:72ch}
.edi .cards{display:flex;flex-wrap:wrap;gap:14px;margin:0 0 30px}
.edi .card{flex:1;min-width:240px;border:1px solid var(--line);border-radius:12px;padding:18px 18px 20px;background:var(--layer)}
.edi .card.cur{border-color:var(--btn);box-shadow:0 0 0 1px var(--btn) inset}
.edi .card .en{display:flex;align-items:center;gap:9px;margin:0 0 8px}
.edi .card .en .nm{font-size:18px;font-weight:600}
.edi .card .pill{font-size:10px;font-weight:700;letter-spacing:.05em;text-transform:uppercase;border-radius:999px;
  padding:3px 9px;background:var(--btn);color:#fff;white-space:nowrap}
.edi .card .tg{font-size:13px;color:var(--muted);line-height:1.55;margin:0}
.edi table{width:100%;border-collapse:collapse;margin:0 0 10px}
.edi caption{text-align:left;font-size:13px;font-weight:600;letter-spacing:.3px;text-transform:uppercase;color:var(--muted);
  padding:22px 0 8px}
.edi th{font-size:12px;font-weight:600;color:var(--muted);text-align:center;padding:6px 10px;border-bottom:1px solid var(--line)}
.edi th.cap{text-align:left}
.edi td{font-size:13px;padding:9px 10px;border-bottom:1px solid var(--line);vertical-align:top}
.edi td.cap{color:var(--fg);width:58%}
.edi td.cell{text-align:center;white-space:nowrap;font-variant-numeric:tabular-nums}
.edi td.cell.yes{color:#24a148;font-weight:600}
.edi td.cell.no{color:var(--muted)}
.edi td.cell.soon{color:#d2a106;font-weight:600}
.edi .foot{margin-top:30px;color:var(--muted);font-size:12px;border-top:1px solid var(--line);padding-top:14px;line-height:1.6}
"""


def _edi_cell(ed, i18n, value) -> str:
    """Localize a comparison cell: Yes / — / Planned are translated; other
    short strings (e.g. 'Basic') stay as authored until a reviewed translation."""
    if value is True:
        return i18n.t("cell.yes")
    if value is False or value is None:
        return "\u2014"
    if value == "Planned":
        return i18n.t("cell.planned")
    return str(value)


def render_editions() -> str:
    """wyrm://editions — an honest Standard vs Enterprise comparison (positioning, no feature gating)."""
    from . import edition as ed
    from . import i18n
    cur = ed.current()
    cards = ""
    for name in (ed.STANDARD, ed.ENTERPRISE):
        is_cur = name == cur
        pill = f"<span class='pill'>{escape(i18n.t('editions.your_edition'))}</span>" if is_cur else ""
        cards += (f"<div class='card{' cur' if is_cur else ''}'>"
                  f"<div class='en'><span class='nm'>{escape(name)}</span>{pill}</div>"
                  f"<p class='tg'>{escape(ed.tagline(name))}</p></div>")
    cap_h = escape(i18n.t("editions.capability"))
    tables = ""
    for g in ed.comparison():
        rows = ""
        for r in g["rows"]:
            rows += (f"<tr><td class='cap'>{escape(r['cap'])}</td>"
                     f"<td class='cell {ed.cell_kind(r['std'])}'>{escape(_edi_cell(ed, i18n, r['std']))}</td>"
                     f"<td class='cell {ed.cell_kind(r['ent'])}'>{escape(_edi_cell(ed, i18n, r['ent']))}</td></tr>")
        tables += (f"<table><caption>{escape(g['name'])}</caption>"
                   f"<tr><th class='cap'>{cap_h}</th>"
                   f"<th>{escape(ed.STANDARD)}</th><th>{escape(ed.ENTERPRISE)}</th></tr>"
                   f"{rows}</table>")
    foot_links = (f"<a href='wyrm://docs'>{escape(i18n.t('menu.docs'))}</a> · "
                  f"<a href='wyrm://roadmap'>{escape(i18n.t('menu.roadmap'))}</a>")
    content = (
        f"<h1>{escape(i18n.t('editions.title'))}</h1>"
        f"<p class='lead'>{escape(i18n.t('editions.lead'))}</p>"
        f"<div class='cards'>{cards}</div>"
        f"{tables}"
        f"<p class='foot'>{escape(i18n.t('editions.foot'))}<br>{foot_links} · "
        "<a href='https://bykh.org'>bykh.org</a></p>")
    return _page(i18n.t("editions.title"), content, EDITIONS_CSS, "edi")


# ====================================================================== history (wyrm://history) — developer: @kwan
HISTORY_CSS = """
main.hist{max-width:900px}
.hist h1{font-size:28px;font-weight:300;margin:0 0 16px}
.hist form{margin:0 0 20px}
.hist .bar{display:flex;gap:10px;align-items:center;justify-content:space-between;margin:0 0 8px}
.hist .bar a.clear{font-size:13px;color:var(--error)}
.hist h2{font-size:13px;font-weight:600;color:var(--muted);letter-spacing:.3px;margin:22px 0 6px;text-transform:uppercase}
.hist .row{display:flex;align-items:center;gap:12px;padding:8px 12px;border-bottom:1px solid var(--line)}
.hist .row:hover{background:var(--hover)}
.hist .t{font-size:12px;color:var(--muted);width:56px;flex:none;font-family:'IBM Plex Mono',monospace}
.hist .ti{flex:1;min-width:0}
.hist .ti a{display:block;font-size:14px;color:var(--fg);overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.hist .ti .u{font-size:12px;color:var(--muted);overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.hist a.del{font-size:12px;color:var(--muted);padding:4px 8px}
.hist a.del:hover{color:var(--error);text-decoration:none;background:var(--layer2)}
.hist .empty{color:var(--muted);padding:40px 0;text-align:center}
@media (max-width:640px){.hist .t{display:none}}
"""


def render_history(entries: list[dict], query: str = "", private: bool = False, closed: list | None = None) -> str:
    from datetime import date, datetime, timedelta
    head = (f"<h1>History</h1><form action='wyrm://history' method='get'><input type='text' name='q' "
            f"value='{escape(query, quote=True)}' placeholder='Search history' autofocus></form>")
    if private:
        return _page("History", head.replace("autofocus", "disabled") +
                     "<p class='empty'>Private and Tor windows don't keep history.</p>", HISTORY_CSS, "hist")
    # "Recently closed" (restore a tab, like other browsers) — shown at the top when not searching
    closed_html = ""
    if closed and not query:
        rows = "".join(
            f"<div class='row'><div class='ti'>"
            f"<a href='{escape(c['url'], quote=True)}' title='{escape(c['url'], quote=True)}'>"
            f"{escape(c.get('title') or c['url'])}</a><div class='u'>{escape(c['url'])}</div></div>"
            f"<a class='del' href='wyrm://do?a=reopen-tab&amp;i={i}' title='Reopen in a new tab'>Reopen</a></div>"
            for i, c in enumerate(closed))
        reopen_all = ("<a class='clear' href='wyrm://do?a=reopen-tab&amp;i=0'>Reopen last</a>"
                      if closed else "")
        closed_html = (f"<div class='bar'><span class='muted'>Recently closed</span>{reopen_all}</div>" + rows)
    if not entries:
        msg = f"No history matches “{escape(query)}”." if query else "Pages you visit will appear here."
        return _page("History", head + closed_html + f"<p class='empty'>{msg}</p>", HISTORY_CSS, "hist")
    today = date.today()
    out, last = [], None
    for e in entries:
        dt = datetime.fromtimestamp(e["ts"])
        d = dt.date()
        if d != last:
            label = ("Today" if d == today else "Yesterday" if d == today - timedelta(days=1)
                     else dt.strftime("%A, %d %B %Y"))
            out.append(f"<h2>{label}</h2>")
            last = d
        title = e["title"] or e["url"]
        out.append(f"<div class='row'><span class='t'>{dt.strftime('%H:%M')}</span><div class='ti'>"
                   f"<a href='{escape(e['url'], quote=True)}' title='{escape(title, quote=True)}'>{escape(title)}</a>"
                   f"<div class='u'>{escape(e['url'])}</div></div>"
                   f"<a class='del' href='wyrm://do?a=hist-del&amp;id={int(e['id'])}' title='Remove from history'>"
                   "Remove</a></div>")
    bar = (f"<div class='bar'><span class='muted'>{len(entries)} page(s){' matching' if query else ''}</span>"
           "<a class='clear' href='wyrm://do?a=hist-clear' onclick=\"return confirm('Clear all browsing history?')\">"
           "Clear all history</a></div>")
    return _page("History", head + closed_html + bar + "".join(out), HISTORY_CSS, "hist")


# ====================================================================== clickjacking proof-of-concept (wyrm://frametest)
def render_frametest(url: str) -> str:
    """Frames the target the way an attacker page would (after Huang et al., USENIX Security 2012). If the
    site is protected, the frame stays empty / refuses to load."""
    safe = escape(url, quote=True) if url.startswith(("http://", "https://")) else ""
    css = """
main.ft{max-width:1100px}
.ft h1{font-size:24px;font-weight:300;margin:0 0 6px}
.ft p{color:var(--muted);font-size:13px;margin:0 0 14px;line-height:1.5}
.ft .stage{position:relative;height:70vh;border:2px dashed var(--error);background:var(--layer)}
.ft iframe{position:absolute;inset:0;width:100%;height:100%;border:0;opacity:.55;background:#fff}
.ft .decoy{position:absolute;left:50%;top:45%;transform:translate(-50%,-50%);pointer-events:none;z-index:2;
  background:var(--error);color:#fff;font-weight:600;padding:14px 26px;font-size:16px;opacity:.85}
"""
    body = ("<h1>Clickjacking proof-of-concept</h1><p>This local page frames the target semi-transparently under a "
            "decoy button, like an attacker's page would. <b>If you can see and use the site below, it can be "
            "framed (vulnerable).</b> If the frame stays blank or shows an error, it is protected. "
            "Method: Huang et al., <i>Clickjacking: Attacks and Defenses</i>, USENIX Security 2012.</p>"
            + (f"<div class='stage'><iframe src='{safe}'></iframe><div class='decoy'>Click here to win!</div></div>"
               if safe else "<p>No valid http(s) target.</p>"))
    return _page("Clickjacking test", body, css, "ft")

