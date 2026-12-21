import {onBeforeUnmount,reactive,watch} from 'vue'
import {api,type ProbeHistoryPoint,type ProbeNode} from './api'
import {mergeProbeHistory,probeSample} from './probe-chart'

export type ProbeView=ProbeNode & {machineID?:number; overview:boolean}
export function historyKey(node:ProbeView){return node.id+':'+(node.machineID??0)}

// Share all charts and duplicate node-group cards through one bounded cache.
export function useProbeHistory(source:()=>ProbeView[]){
 const histories=reactive(new Map<string,ProbeHistoryPoint[]>())
 const errors=reactive(new Map<string,string>())
 const nextFetch=new Map<string,number>(),pending=new Set<string>(),inFlight=new Set<string>(),queue:string[]=[]
 let nodes=new Map<string,ProbeView>(),active=0,disposed=false
 function pump(){
  while(!disposed&&active<4&&queue.length){
   const id=queue.shift()!
   const node=nodes.get(id)
   if(!node){pending.delete(id);continue}
   active++;inFlight.add(id)
   void api<ProbeHistoryPoint[]>(`node-status/${node.id}/history${node.machineID?"?machine="+node.machineID:""}`).then(points=>{
    if(disposed||!nodes.has(id))return
    histories.set(id,mergeProbeHistory(points,histories.get(id)||[]));errors.delete(id);nextFetch.set(id,Date.now()+60000)
   }).catch((error:Error)=>{
    if(disposed||!nodes.has(id))return
    errors.set(id,error.message);nextFetch.set(id,Date.now()+30000)
   }).finally(()=>{active--;inFlight.delete(id);pending.delete(id);pump()})
  }
 }
 watch(source,current=>{
  nodes=new Map(current.filter(node=>!node.overview).map(node=>[historyKey(node),node]))
  for(const id of histories.keys())if(!nodes.has(id)){histories.delete(id);errors.delete(id);nextFetch.delete(id)}
  for(let i=queue.length-1;i>=0;i--)if(!nodes.has(queue[i])){pending.delete(queue[i]);queue.splice(i,1)}
  for(const [id,node] of nodes){
   const sample=probeSample(node),history=histories.get(id)||[]
   histories.set(id,sample?mergeProbeHistory(history,[sample]):history)
   if(Date.now()>=(nextFetch.get(id)||0)&&!pending.has(id)){pending.add(id);queue.push(id)}
  }
  pump()
 },{immediate:true})
 onBeforeUnmount(()=>{disposed=true;queue.length=0;histories.clear();errors.clear();nextFetch.clear();pending.clear();inFlight.clear();nodes.clear()})
 return {histories,errors}
}
