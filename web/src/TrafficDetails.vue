<script setup lang="ts">
import { ref, watch } from 'vue'
import { api, bytes, type Rule } from './api'

type Row = {
 day:string;rule_id:number;rule_name:string;node_id:number;ingress:string
 egress_id:number;egress:string;rate:number;actual:number;charged:number|null
}
type Details = { items:Row[];days:number;total:number;actual:number;charged:number|null }
const props=defineProps<{modelValue:boolean;rules:Rule[];userId?:number}>()
const emit=defineEmits<{'update:modelValue':[open:boolean]}>()
const result=ref<Details>(), loading=ref(false), error=ref('')
const page=ref(1), rule=ref<number>(), day=ref('')
let generation=0
async function load(p=1){
 const request=++generation
 page.value=p
 loading.value=true
 error.value=''
 result.value=undefined
 const query=new URLSearchParams({page:String(p)})
 if(rule.value)query.set('rule_id',String(rule.value))
 if(day.value)query.set('day',day.value)
 try{
  const path=props.userId?`admin/users/${props.userId}/`:''
  const data=await api<Details>(path+'rules/traffic?'+query)
  if(request===generation)result.value=data
 }catch(e){
  if(request===generation)error.value=e instanceof Error?e.message:'流量明细加载失败'
 }finally{
  if(request===generation)loading.value=false
 }
}
watch(()=>[props.modelValue,props.userId],()=>{
 generation++
 if(props.modelValue){rule.value=undefined;day.value='';load()}
})
</script>
<template>
 <el-dialog :model-value="modelValue" title="流量明细" width="min(960px, 94vw)" class="managed-form-dialog" @update:model-value="emit('update:modelValue',$event)">
  <div class="filters">
   <el-date-picker v-model="day" value-format="YYYY-MM-DD" type="date" placeholder="全部日期（北京时间）" clearable @change="load()"/>
   <el-select v-model="rule" clearable filterable placeholder="全部规则" style="width:230px" @change="load()">
    <el-option v-for="r in rules" :key="r.id" :value="r.id" :label="r.name||'#'+r.id"/>
   </el-select>
   <el-button @click="load(page)">刷新</el-button>
  </div>
  <el-alert v-if="error" type="error" :title="error" :closable="false"/>
  <div v-else v-loading="loading" style="min-height:160px">
   <template v-if="result">
    <div class="summary">
     <span>{{ day || '近 '+result.days+' 天' }}</span>
     <span>实际流量 <strong>{{ bytes(result.actual) }}</strong></span>
     <span>消耗额度 <strong>{{ result.charged==null?'—':bytes(result.charged) }}</strong></span>
    </div>
    <el-table :data="result.items" max-height="48vh" empty-text="暂无流量明细">
     <el-table-column prop="day" label="日期" width="116"/>
     <el-table-column label="规则" min-width="135" show-overflow-tooltip><template #default="{row}">{{row.rule_name || '#'+row.rule_id}}</template></el-table-column>
     <el-table-column label="入口 → 出口" min-width="175" show-overflow-tooltip><template #default="{row}">{{row.ingress||'#'+row.node_id}} → {{row.egress_id<0?'—':row.egress_id===0?'直转':row.egress||'#'+row.egress_id}}</template></el-table-column>
     <el-table-column label="倍率" width="90"><template #default="{row}">{{row.rate<0?'—':row.rate/10000+'×'}}</template></el-table-column>
     <el-table-column label="实际流量" min-width="110"><template #default="{row}">{{bytes(row.actual)}}</template></el-table-column>
     <el-table-column label="消耗额度" min-width="110"><template #default="{row}">{{row.charged==null?'—':bytes(row.charged)}}</template></el-table-column>
    </el-table>
    <el-pagination v-if="result.total>50" :page-size="50" :total="result.total" :current-page="page" layout="prev,pager,next,total" @current-change="load"/>
   </template>
  </div>
 </el-dialog>
</template>
<style scoped>
.filters,.summary{display:flex;align-items:center;gap:12px;flex-wrap:wrap;margin-bottom:16px}
.summary{gap:20px;color:var(--el-text-color-secondary)}
.summary strong{color:var(--el-text-color-primary)}
</style>
