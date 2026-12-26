<script setup lang="ts">
import { computed, reactive, ref, watch } from 'vue'
import { ElMessage, ElMessageBox } from 'element-plus'
import PageShell from '../PageShell.vue'
import { usePage } from '../page'
import { api } from '../api'
type Config={device:string;selection:string;match:string;ordinal:number;ignore_temporary:boolean;record_id:string;enabled:boolean;provider:string;record_name:string;zone_id:string;token:string;ipv4:boolean;ipv6:boolean;interval_seconds:number;ttl:number;ipv4_url:string;ipv6_url:string;ip_source:'api'|'interface'|'recovery';ignore_private_ips:boolean}
type Status={generation?:number;state?:string;ipv4?:string;ipv6?:string;checked_unix?:number;updated_unix?:number;error?:string}
type Task={task_id:number;config:Config;generation:number;status:Status}
type Details={node_name:string;protocol_version:number;online:boolean;tasks:Task[]}
type Address={device:string;ip:string;temporary?:boolean;local?:boolean;loopback?:boolean}
type Preview={family?:string;error?:string;addresses?:Address[];device?:string;local_ip?:string;ip?:string;elapsed_ms?:number}
const id=location.pathname.match(/^\/admin\/nodes\/([1-9]\d*)\/ddns$/)?.[1]
const base=`admin/nodes/${id}/ddns`
const data=ref<Details>(),show=ref(false),editing=ref<number>(),addresses=ref<Address[]>([]),fetching=ref(false),preview=ref<Preview[]>([])
const defaults=():Config=>({device:'',selection:'',match:'',ordinal:1,ignore_temporary:false,record_id:'',enabled:true,provider:'cloudflare',record_name:'',zone_id:'',token:'',ipv4:true,ipv6:false,interval_seconds:300,ttl:300,ipv4_url:'https://api.ipify.org',ipv6_url:'https://api6.ipify.org',ip_source:'api',ignore_private_ips:true})
const form=reactive(defaults())
const {me,loading,error,refresh,busy,run}=usePage(async()=>{if(!id)throw Error('节点地址无效');data.value=await api<Details>(base)},{admin:true,interval:5000})
const isAPI=computed(()=>form.ip_source==='api')
const family=computed({
 get:()=>form.ipv6?'AAAA':'A',
 set:(value:string)=>{
  form.ipv6=value==='AAAA'
  form.ipv4=!form.ipv6
  form.ignore_temporary=false
  form.record_id=''
  changeSelection()
 }
})
const boundDevice=ref(false)
const mode=computed({
 get:()=>isAPI.value&&boundDevice.value?'device':form.selection,
 set:(value:string)=>{
  boundDevice.value=value==='device'
  form.selection=boundDevice.value?'':value
  if(isAPI.value)form.device=value===''||value==='ip'?'':'*'
  changeSelection()
 }
})
const showDevice=computed(()=>!isAPI.value||!!mode.value&&mode.value!=='ip')
function changeSource(){
 if(form.ip_source!=='recovery'&&!addresses.value.length)refreshAddresses()
 form.selection=''
 boundDevice.value=false
 form.device=form.ip_source==='interface'?'*':''
 changeSelection()
}
const devices=computed(()=>[...new Set(addresses.value.map(a=>a.device))])
const available=computed(()=>addresses.value.filter(a=>
 (!showDevice.value||!form.device||form.device==='*'||a.device===form.device)
 &&a.ip.includes(':')===form.ipv6&&!(a.temporary&&form.ignore_temporary)&&!(isAPI.value&&a.loopback)))
const addressRows=computed(()=>available.value.map((address,index)=>({
 ...address,family:form.ipv6?'IPv6':'IPv4',ordinal:index+1,disabled:!isAPI.value&&!!address.local&&form.ignore_private_ips
})))
function pickAddress(row:{ordinal:number;disabled:boolean}){
 if(busy.value||row.disabled)return
 suggestOrdinal.value=false
 form.ordinal=row.ordinal
}
const supported=computed(()=>!!data.value?.online&&data.value.protocol_version>=40)
watch(form,()=>preview.value=[])
function suggestCredentials(query:string,done:(items:{value:string;task:number}[])=>void){
 const needle=query.trim()
 const matches=(data.value?.tasks||[]).filter(({task_id,config})=>
  task_id!==editing.value&&config.token&&
  (config.token.startsWith(needle)||config.record_name.toLowerCase().includes(needle.toLowerCase())))
 done(matches.map(({task_id,config})=>({value:(config.record_name||'未命名')+' · #'+task_id,task:task_id})))
}
function itemZone(task:number){
 return data.value?.tasks.find(t=>t.task_id===task)?.config.zone_id
}
function copyCredentials(item:Record<string,unknown>){
 const cfg=data.value?.tasks.find(t=>t.task_id===item.task)?.config
 if(cfg){form.token=cfg.token;if(!form.zone_id.trim())form.zone_id=cfg.zone_id}
 else form.token=''
}
// Only suggest an ordinal until the user explicitly chooses one.
const suggestOrdinal=ref(false)
function changeSelection(){
 form.match=''
 form.ordinal=1
 suggestOrdinal.value=form.selection==='index'
}
watch([suggestOrdinal,addressRows],()=>{
 if(!suggestOrdinal.value)return
 const first=addressRows.value.find(a=>!a.disabled)
 if(first)form.ordinal=first.ordinal
})
function open(t?:Task){
 suggestOrdinal.value=false
 editing.value=t?.task_id
 Object.assign(form,defaults(),t?.config)
 form.ordinal ||= 1
 boundDevice.value=isAPI.value&&!form.selection&&!!form.device
 if(form.ip_source==='interface'&&!form.device)form.device='*'
 if(isAPI.value)form.ignore_private_ips=true
 if(isAPI.value&&form.selection==='ip')form.device=''
 show.value=true
 preview.value=[]
 addresses.value=[]
 if(form.ip_source!=='recovery')refreshAddresses()
}
function refreshAddresses(){
 if(supported.value&&!fetching.value){
 preview.value=[]
 addresses.value=[]
 fetching.value=true
 api<Preview>(base+'/preview','POST',{}).then(r=>{addresses.value=r.addresses||[];if(r.error)ElMessage.warning(r.error)}).catch(e=>ElMessage.warning(e.message)).finally(()=>fetching.value=false)
 }
}
async function test(){
 const snapshot=JSON.stringify(form)
 const config={...form,token:'',zone_id:'',record_id:''}
 const label=form.ipv6?'IPv6':'IPv4'
 let result:Preview
 try{result=await api<Preview>(base+'/preview','POST',{config})}
 catch(e){result={error:(e as Error).message}}
 if(snapshot===JSON.stringify(form))preview.value=[{...result,family:label}]
}
const states:Record<string,string>={disabled:'已关闭',pending:'等待节点更新',ok:'已同步',error:'更新失败',partial:'部分同步'}
const time=(unix?:number)=>unix?new Date(unix*1000).toLocaleString():'—'
async function save(){
 const create=editing.value===undefined
 await api(create?base:base+'/'+editing.value,create?'POST':'PUT',form)
 show.value=false
 await refresh()
 ElMessage.success('DDNS 配置已保存并下发')
}
async function update(t:Task){
 await api(base+'/'+t.task_id+'/run','POST',{})
 await refresh()
 ElMessage.success('已通知节点立即检查')
}
async function remove(t:Task){
 if(!await ElMessageBox.confirm('删除此任务后保留 Cloudflare 上的 DNS 记录。','删除 '+t.config.record_name,{type:'warning'}).then(()=>true,()=>false))return
 await api(base+'/'+t.task_id,'DELETE')
 await refresh()
}
</script>
<template>
 <PageShell :me="me" :loading="loading" :error="error" active="nodes" admin>
  <div class="managed-rules-heading"><a class="back-link" href="/admin/nodes">← 返回节点管理</a><span>{{data?.node_name}} · DDNS</span></div>
  <nav class="admin-resource-tabs"><a href="/admin/nodes">节点管理</a><a :href="`/admin/nodes/${id}/ddns`" class="active">DDNS</a><a :href="`/admin/nodes/${id}/ip-recovery`">自动换 IP</a></nav>
  <section class="surface" v-if="data">
   <div class="section-header"><strong>DDNS 任务 · {{data.tasks.length}}</strong><el-button type="primary" @click="open()">＋ 添加 DDNS</el-button></div>
   <el-alert v-if="data.protocol_version<40" type="warning" title="请先升级节点端以使用多 IP DDNS 和地址测试。" :closable="false"/>
   <el-table :data="data.tasks" row-key="task_id" empty-text="暂无 DDNS 任务">
    <el-table-column label="域名" min-width="185"><template #default="{row}"><strong>{{row.config.record_name||'未配置'}}</strong><div class="field-tip">{{[row.config.ipv4?'A':'',row.config.ipv6?'AAAA':''].filter(Boolean).join(' / ')}}</div></template></el-table-column>
    <el-table-column label="地址来源" min-width="160"><template #default="{row}"><span v-if="row.config.ip_source==='recovery'">跟随自动换 IP</span><span v-else>{{row.config.ip_source==='interface'?'网卡':'公网 API'}} · {{row.config.device==='*'?'全部网卡':row.config.device||(row.config.selection==='ip'?'指定 IP':row.config.ip_source==='api'?'系统默认':'全部网卡')}}</span><div class="field-tip">{{row.config.match}} {{row.config.ordinal?'第 '+row.config.ordinal+' 个':''}}</div></template></el-table-column>
    <el-table-column label="已同步 IP" min-width="170"><template #default="{row}">{{[row.status.ipv4,row.status.ipv6].filter(Boolean).join(' / ')||'—'}}</template></el-table-column>
    <el-table-column label="状态" min-width="140"><template #default="{row}"><el-tag :type="row.status.state==='ok'?'success':row.status.error?'warning':'info'">{{states[row.status.state]||'待检查'}}</el-tag><div v-if="row.status.error" class="danger">{{row.status.error}}</div></template></el-table-column>
    <el-table-column label="最近检查 / 变更" min-width="176"><template #default="{row}">{{time(row.status.checked_unix)}}<div class="field-tip">{{time(row.status.updated_unix)}}</div></template></el-table-column>
    <el-table-column label="操作" width="199"><template #default="{row}"><el-button link type="primary" @click="open(row)">编辑</el-button><el-button link type="primary" :disabled="busy||!row.config.enabled" @click="run(()=>update(row))">立即更新</el-button><el-button link type="danger" :disabled="busy" @click="run(()=>remove(row))">删除</el-button></template></el-table-column>
   </el-table>
  </section>
  <el-dialog v-model="show" :title="editing===undefined?'添加 DDNS':'编辑 DDNS'" width="700px" top="4vh" class="managed-form-dialog" destroy-on-close :close-on-click-modal="false">
    <el-form label-position="top" @submit.prevent="run(save)" :disabled="busy">
     <el-form-item label="启用 DDNS"><el-switch v-model="form.enabled"/></el-form-item>
     <div class="form-grid"><el-form-item label="DNS 服务商"><el-select v-model="form.provider"><el-option label="Cloudflare" value="cloudflare"/></el-select></el-form-item><el-form-item label="记录域名"><el-input v-model="form.record_name" placeholder="node.example.com"/></el-form-item></div>
     <el-form-item label="Cloudflare API Token">
      <el-autocomplete v-model="form.token" type="password" show-password autocomplete="off" style="width:100%"
       :fetch-suggestions="suggestCredentials" :debounce="80" @select="copyCredentials"
       placeholder="输入 Token 或选择已有凭证">
       <template #default="{item}">{{item.value}} · {{form.zone_id.trim()||!itemZone(item.task)?'复用 Token':'复用 Token 和 Zone ID'}}</template>
      </el-autocomplete>
     </el-form-item>
     <el-form-item label="Zone ID"><el-input v-model="form.zone_id" placeholder="留空自动识别（需要 Zone 读取权限）"/></el-form-item>
     <el-form-item label="Record ID（可选）"><el-input v-model.trim="form.record_id" placeholder="同名同类型的多条记录分别填写各自的 Record ID"/></el-form-item>
     <div class="form-section-title">IP 获取设置</div>
     <el-form-item label="记录类型"><el-radio-group v-model="family"><el-radio value="A">IPv4 / A</el-radio><el-radio value="AAAA">IPv6 / AAAA</el-radio></el-radio-group></el-form-item>
     <el-form-item label="IP 获取方式"><el-select v-model="form.ip_source" @change="changeSource"><el-option label="通过公网 API 查询" value="api"/><el-option label="通过网卡获取" value="interface"/><el-option label="跟随自动换 IP" value="recovery"/></el-select></el-form-item>
     <el-form-item v-if="form.ip_source==='recovery'&&form.ipv6" label="跟随 IPv6 序号"><el-input-number v-model="form.ordinal" :min="1" :max="65535" :precision="0"/></el-form-item>
     <template v-if="form.ip_source!=='recovery'">
     <div :class="{'form-grid':showDevice}">
      <el-form-item :label="isAPI?'源地址选择':'地址选择'">
       <el-select v-model="mode">
        <el-option value="" :label="isAPI?'系统默认':'自动选择'"/>
        <el-option v-if="isAPI" value="device" label="按网卡自动选择"/>
        <el-option v-if="isAPI" value="ip" label="指定 IP"/>
        <el-option value="index" label="按序号选择"/>
        <el-option value="cidr" label="CIDR 匹配"/>
        <el-option value="regex" label="正则匹配"/>
       </el-select>
      </el-form-item>
      <el-form-item v-if="showDevice" label="网络接口"><el-select v-model="form.device" filterable allow-create default-first-option :loading="fetching" placeholder="选择或输入网卡名"><el-option label="全部网卡" value="*"/><el-option v-for="d in devices" :key="d" :value="d"/></el-select></el-form-item>
     </div>
     <el-form-item v-if="form.selection==='ip'" label="本地源 IP"><el-select v-model="form.match" filterable allow-create default-first-option placeholder="选择或手动输入本地 IP"><el-option v-for="a in available" :key="a.device+a.ip" :label="a.device+' · '+a.ip" :value="a.ip"/></el-select></el-form-item>
     <el-form-item v-if="['regex','cidr'].includes(form.selection)" :label="form.selection==='regex'?'正则表达式':'地址网段'"><el-input v-model="form.match" :placeholder="form.selection==='regex'?'^10[.]0[.]':'10.0.0.0/24'"/></el-form-item>
     <template v-if="form.selection==='index'">
      <div class="form-grid">
       <el-form-item label="IP 序号">
        <el-input-number v-model="form.ordinal" :min="1" :max="65535" :precision="0" @change="suggestOrdinal=false"/>
       </el-form-item>
       <el-form-item label="节点当前 IP">
        <el-button :loading="fetching" :disabled="!supported" @click="refreshAddresses">刷新</el-button>
       </el-form-item>
      </div>
      <el-table :data="addressRows" :max-height="240" @row-click="pickAddress"
       :empty-text="fetching?'加载中…':!supported?'节点离线或版本不支持预览':'暂无可用地址'">
       <el-table-column label="序号" width="85">
        <template #default="{row}">
         <el-radio :model-value="form.ordinal" :value="row.ordinal" :disabled="row.disabled"
          :aria-label="row.family+' '+row.ip" @change="pickAddress(row)">{{row.ordinal}}</el-radio>
        </template>
       </el-table-column>
       <el-table-column label="类型" prop="family" width="76"/>
       <el-table-column label="IP 地址" prop="ip" min-width="132"/>
       <el-table-column label="网卡" prop="device" min-width="90"/>
      </el-table>
     </template>
     <el-form-item v-if="['regex','cidr'].includes(form.selection)" label="匹配后的 IP 序号"><el-input-number v-model="form.ordinal" :min="1" :max="65535"/><span class="field-tip">按匹配地址的 IP 数值升序排列。</span></el-form-item>
     <el-form-item v-if="!isAPI">
      <el-checkbox v-model="form.ignore_private_ips">忽略内网 IP 和回环地址</el-checkbox>
     </el-form-item>
     <el-form-item v-if="form.ipv6"><el-checkbox v-model="form.ignore_temporary">忽略 IPv6 临时地址</el-checkbox></el-form-item>
     </template>
     <el-button :disabled="form.ip_source!=='recovery'&&(!supported||fetching)" @click="run(test)">测试获取 IP</el-button>
     <span class="field-tip"> 只查询地址，不更新 DNS</span>
     <el-alert v-for="(p,i) in preview" :key="i" :closable="false" :type="p.error?'error':'success'" :title="p.family+' · '+(p.error||(form.ip_source==='recovery'?p.ip:[p.device,p.local_ip,p.ip!==p.local_ip?'→ '+p.ip:'',(p.elapsed_ms||0)+' ms'].filter(Boolean).join(' · ')))"/>
     <div class="form-section-title">更新设置</div>
     <div class="form-grid"><el-form-item label="检查间隔 / 秒"><el-input-number v-model="form.interval_seconds" :min="60" :max="86400"/></el-form-item><el-form-item label="DNS TTL / 秒"><el-input-number v-model="form.ttl" :min="1" :max="86400"/><span class="field-tip">1 为自动；其余为 60–86400。</span></el-form-item></div>
     <template v-if="form.ip_source==='api'"><el-form-item v-if="form.ipv4" label="IPv4 获取地址"><el-input v-model="form.ipv4_url"/></el-form-item><el-form-item v-if="form.ipv6" label="IPv6 获取地址"><el-input v-model="form.ipv6_url"/></el-form-item></template>
    </el-form>
    <template #footer><el-button @click="show=false">取消</el-button><el-button type="primary" :loading="busy" @click="run(save)">保存并下发</el-button></template>
  </el-dialog>
 </PageShell>
</template>
