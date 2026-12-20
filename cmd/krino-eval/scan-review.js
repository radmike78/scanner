'use strict';

// Keep the user's full selection intact until the server accepts a batch.
// The worker and queue independently authorize every image and alias.
function registryReview(rows,scope,catalog,now,continued=false){
  const grouped=new Map();
  for(const image of rows){
    const info=scope(image);
    if(!info||info.offline||!info.connected||!(Date.parse(info.due)>now))
      throw Error('Refresh registry access before scanning.');
    const {registry,authority,repository,capture}=info;
    const links=grouped.get(image.digest)||[];
    if(links.length>=64||links.length&&links[0].image.platform!==image.platform)
      throw Error('Narrow the selection. Use one platform and at most 64 references per digest.');
    links.push({registry,authority,repository,capture,image});
    grouped.set(image.digest,links);
  }
  const targets=[];
  let bytes=0;
  for(const [digest,links] of grouped){
    const matches=catalog.filter(item=>item.digest===digest&&links.every(l=>
      item.platform===l.image.platform&&(!item.origin||
        item.origin.registry===l.registry&&item.origin.authority===l.authority&&
        item.origin.repository===l.repository&&(!item.origin.index||item.origin.index===l.image.index))));
    if(matches.length>1)throw Error('Ambiguous image approval. Refresh the catalog.');
    if(!matches.length){
      if(grouped.size<=32&&!continued)
        throw Error('Selection unavailable. Each digest and platform must match an approved local image or exact transfer grant. No images were queued.');
      continue;
    }
    // Leave space for the engine choices, policy, schedule and JSON delimiters.
    const target={image:matches[0],links};
    const size=new TextEncoder().encode(JSON.stringify(target)).length+512;
    if(size>127*1024)throw Error('Too many tag references for one image. Narrow the selection.');
    if(bytes+size>127*1024||targets.length===32)break;
    targets.push(target);
    bytes+=size;
  }
  if(!targets.length)
    throw Error('No remaining image has an exact current grant. Refresh approvals after the operator approves the next set.');
  return targets;
}

function scannerAvailability(catalog,name,now){
  const expires=Date.parse(catalog.expires),feed=Date.parse(catalog.feeds[name]);
  const until=Math.min(expires,feed);
  const valid=Number.isFinite(until)&&until>now;
  let issue='';
  if(!Number.isFinite(until))issue='Unavailable';
  else if(!valid)issue=expires<=feed?'Policy expired':'Feed expired';
  else if(until-now<=3600000)issue=expires<=feed?'Policy expires within an hour':'Feed expires within an hour';
  const media=catalog.media_issues?.[name];
  if(valid&&media){
    const advice={reader:'Install the approved executable',database:'Check database access and size',
      metadata:'Restore approved metadata',matcher:'Check the matcher record',credential:'Check the private service credential',
      ecosystem:'Choose a supported package ecosystem'};
    return {until,valid:false,issue:advice[media]||'Check scanner media'};
  }
  return {until,valid,issue};
}

// A prior assessment or Pod export can nominate an image but cannot grant
// registry access. Only dispatch the worker's current, exact local identity.
function reviewedManifest(images,review){
  const matches=images.filter(i=>!i.origin&&i.digest===review.digest&&
    (!review.platform||i.platform===review.platform));
  if(!/^sha256:[a-f0-9]{64}$/.test(review.digest)||matches.length!==1)
    throw Error('No single staged image matches this manifest and platform. Check the approved media or select the repository in Integrations.');
  return [{image:matches[0],links:[]}];
}
