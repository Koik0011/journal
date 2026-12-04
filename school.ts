// Supabase Edge Function «school»: сервер сайта «Журнал класса».
// Что делает: вход по логину и паролю (учитель и ученики), выдаёт и проверяет подписанный токен,
// отдаёт и сохраняет данные журнала, хранит файлы домашних заданий, а учитель сам заводит учеников,
// задаёт и меняет их логины и пароли, меняет свои. Есть код восстановления на случай забытого пароля.
// Деплой: имя school, Verify JWT ВЫКЛЮЧЕН (вход и роль функция проверяет сама).
// Таблицы: school-setup.sql. Ключ service_role берётся из секретов Supabase, на сайте его нет.
// Пароли хранятся только как PBKDF2-хеши. Таблицы sch_* закрыты для сайта (RLS без политик).

// ==PURE-START==
export const ITER = 100000
const TTL = 14 * 864e5
const enc = new TextEncoder()
const dec = new TextDecoder()

const b64 = (u: Uint8Array) => {
  let s = ''
  for (let i = 0; i < u.length; i++) s += String.fromCharCode(u[i])
  return btoa(s)
}
const unb64 = (s: string) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0))
const b64u = (u: Uint8Array) => b64(u).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
const unb64u = (s: string) => unb64(s.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((s.length + 3) % 4))
const same = (a: Uint8Array, b: Uint8Array) => {
  if (a.length !== b.length) return false
  let d = 0
  for (let i = 0; i < a.length; i++) d |= a[i] ^ b[i]
  return d === 0
}
const ALPHA = 'abcdefghjkmnpqrstuvwxyz23456789'
export function rid(n: number) {
  const r = crypto.getRandomValues(new Uint8Array(n))
  let s = ''
  for (let i = 0; i < n; i++) s += ALPHA[r[i] % ALPHA.length]
  return s
}

async function pbkdf2(pass: string, salt: Uint8Array, iter: number) {
  const k = await crypto.subtle.importKey('raw', enc.encode(pass), 'PBKDF2', false, ['deriveBits'])
  return new Uint8Array(await crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt, iterations: iter }, k, 256))
}
export async function hashPass(pass: string) {
  const salt = crypto.getRandomValues(new Uint8Array(16))
  return ITER + '.' + b64(salt) + '.' + b64(await pbkdf2(pass, salt, ITER))
}
export async function checkPass(pass: string, ph: string) {
  const [it, s, h] = String(ph || '').split('.')
  if (!it || !s || !h) return false
  return same(await pbkdf2(pass, unb64(s), +it), unb64(h))
}
async function hmac(key: string, msg: string) {
  const k = await crypto.subtle.importKey('raw', enc.encode(key), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign'])
  return new Uint8Array(await crypto.subtle.sign('HMAC', k, enc.encode(msg)))
}
async function mkToken(secret: string, u: any, now: number) {
  const p = b64u(enc.encode(JSON.stringify({ u: u.login, r: u.role, v: u.pv, e: now + TTL })))
  return p + '.' + b64u(await hmac(secret, p))
}
async function readToken(secret: string, t: any, now: number) {
  const parts = String(t || '').split('.')
  if (parts.length !== 2) return null
  try {
    if (!same(await hmac(secret, parts[0]), unb64u(parts[1]))) return null
    const p = JSON.parse(dec.decode(unb64u(parts[0])))
    return p && p.e > now ? p : null
  } catch (_) {
    return null
  }
}

class HttpErr extends Error {
  s: number
  code: string
  constructor(s: number, m: string, code = '') {
    super(m)
    this.s = s
    this.code = code
  }
}
const norm = (s: any) => String(s == null ? '' : s).trim().toLowerCase()
const okLogin = (s: string) => /^[\p{L}\p{N}._-]{3,32}$/u.test(s)
const okPass = (s: string) => typeof s === 'string' && s.length >= 6 && s.length <= 72
const FILE_TYPES: Record<string, string> = {
  pdf: 'application/pdf', png: 'image/png', jpg: 'image/jpeg', jpeg: 'image/jpeg', gif: 'image/gif',
  webp: 'image/webp', txt: 'text/plain', md: 'text/markdown', csv: 'text/csv', json: 'application/json',
  mp4: 'video/mp4', webm: 'video/webm',
}
const FILE_MAX_B64 = 5_600_000 // около 4 МБ файла

export interface U {
  login: string; role: string; ph: string; pv: number; name: string
  class_id: string | null; student_id: string | null
  must_change: boolean; fails: number; lock_until: number
}
export interface Store {
  cfgGet(k: string): Promise<string | null>
  cfgAdd(k: string, v: string): Promise<void>
  cfgSet(k: string, v: string): Promise<void>
  userGet(login: string): Promise<U | null>
  userByStudent(sid: string): Promise<U | null>
  userPut(u: U): Promise<void>
  userRename(oldLogin: string, newLogin: string): Promise<void>
  userDel(login: string): Promise<void>
  userList(): Promise<U[]>
  stateGet(): Promise<{ data: any; rev: number }>
  stateSave(data: any, rev: number): Promise<boolean>
  fileGet(id: string): Promise<any | null>
  filePut(f: any): Promise<void>
  fileList(): Promise<{ id: string; at: number }[]>
  fileDel(ids: string[]): Promise<void>
}

function recCode() {
  const g = () => rid(4).toUpperCase()
  return [g(), g(), g(), g()].join('-')
}
const recNorm = (s: any) => String(s || '').toUpperCase().replace(/[^A-Z0-9]/g, '')

function forStudent(data: any, u: U) {
  const cl = (data.classes || []).find((c: any) => c.id === u.class_id)
  if (!cl) return { v: 1, title: data.title, classes: [] }
  const c = JSON.parse(JSON.stringify(cl))
  ;(c.tests || []).forEach((t: any) => (t.qs || []).forEach((q: any) => { delete q.ans }))
  return { v: 1, title: data.title, classes: [c] }
}
function findStudent(data: any, cid: string, sid: string) {
  const c = (data.classes || []).find((x: any) => x.id === cid)
  const s = c && (c.students || []).find((x: any) => x.id === sid)
  return s ? { c, s } : null
}
function checkData(d: any) {
  if (!d || typeof d !== 'object' || !Array.isArray(d.classes) || typeof d.title !== 'string') throw new HttpErr(400, 'Некорректные данные журнала')
  for (const c of d.classes) {
    if (!c || typeof c.id !== 'string' || !Array.isArray(c.students) || !Array.isArray(c.lessons) || !Array.isArray(c.hws) || !Array.isArray(c.tests))
      throw new HttpErr(400, 'Некорректные данные класса')
  }
  if (JSON.stringify(d).length > 3_000_000) throw new HttpErr(413, 'Журнал слишком большой')
}

export async function handle(st: Store, b: any, now = Date.now()): Promise<{ s: number; b: any }> {
  const a = String(b && b.a || '')
  try {
    if (a === 'ping') return { s: 200, b: { ok: true } }

    let secret = await st.cfgGet('secret')
    if (!secret) {
      await st.cfgAdd('secret', rid(48))
      secret = await st.cfgGet('secret')
    }
    const sec = secret as string

    const session = async (u: U, extra: any = {}) => ({
      token: await mkToken(sec, u, now), role: u.role, login: u.login, name: u.name,
      must_change: !!u.must_change, me: { class_id: u.class_id, student_id: u.student_id }, ...extra,
    })
    const who = async (allowMust = false) => {
      const p = await readToken(sec, b.t, now)
      const u = p ? await st.userGet(p.u) : null
      if (!p || !u || u.pv !== p.v || u.role !== p.r) throw new HttpErr(401, 'Войдите заново', 'auth')
      if (u.must_change && !allowMust) throw new HttpErr(403, 'Сначала задайте свой логин и пароль', 'must_change')
      return u
    }
    const teacher = async () => {
      const u = await who()
      if (u.role !== 'teacher') throw new HttpErr(403, 'Только для учителя', 'role')
      return u
    }
    const miss = async (u: U | null) => {
      if (u) {
        u.fails++
        if (u.fails >= 6) { u.lock_until = now + 10 * 60000; u.fails = 0 }
        await st.userPut(u)
      } else await hashPass('x')
      throw new HttpErr(401, 'Неверный логин или пароль', 'bad')
    }
    const lockCheck = (u: U) => {
      if (u.lock_until > now) throw new HttpErr(429, 'Слишком много попыток. Подождите ' + Math.ceil((u.lock_until - now) / 60000) + ' мин.', 'lock')
    }
    const clean = async (u: U) => {
      if (u.fails || u.lock_until) { u.fails = 0; u.lock_until = 0; await st.userPut(u) }
    }

    switch (a) {
      case 'login': {
        const u = await st.userGet(norm(b.login))
        if (!u) return await miss(null)
        lockCheck(u)
        if (!(await checkPass(String(b.password || ''), u.ph))) return await miss(u)
        await clean(u)
        return { s: 200, b: await session(u) }
      }
      case 'load': {
        const u = await who(true)
        const { data, rev } = await st.stateGet()
        return { s: 200, b: { rev, role: u.role, login: u.login, name: u.name, must_change: !!u.must_change,
          me: { class_id: u.class_id, student_id: u.student_id }, data: u.role === 'teacher' ? data : forStudent(data, u) } }
      }
      case 'save': {
        await teacher()
        checkData(b.data)
        if (!(await st.stateSave(b.data, +b.rev))) throw new HttpErr(409, 'Журнал изменён с другого устройства. Обновите страницу.', 'conflict')
        const keep = new Set<string>()
        for (const c of b.data.classes) for (const s of c.students) if (s && s.id) keep.add(s.id)
        for (const u of await st.userList()) {
          if (u.role !== 'student') continue
          if (!u.student_id || !keep.has(u.student_id)) await st.userDel(u.login)
        }
        const used = new Set<string>()
        for (const c of b.data.classes) for (const h of c.hws) for (const f of h.files || []) if (f && f.id) used.add(f.id)
        const old = (await st.fileList()).filter((f) => !used.has(f.id) && now - f.at > 36e5).map((f) => f.id)
        if (old.length) await st.fileDel(old)
        return { s: 200, b: { rev: +b.rev + 1 } }
      }
      case 'users': {
        await teacher()
        const list = (await st.userList()).filter((u) => u.role === 'student')
          .map((u) => ({ login: u.login, name: u.name, class_id: u.class_id, student_id: u.student_id }))
        return { s: 200, b: { users: list } }
      }
      case 'setUser': {
        await teacher()
        const { data } = await st.stateGet()
        const f = findStudent(data, String(b.class_id || ''), String(b.student_id || ''))
        if (!f) throw new HttpErr(404, 'Ученика нет в сохранённом журнале. Сохраните журнал и повторите.')
        const login = b.login ? norm(b.login) : ''
        const pass = b.password ? String(b.password) : ''
        if (login && !okLogin(login)) throw new HttpErr(400, 'Логин: от 3 до 32 знаков, буквы, цифры, точка, дефис, подчёркивание')
        if (pass && !okPass(pass)) throw new HttpErr(400, 'Пароль: от 6 до 72 знаков')
        const ex = await st.userByStudent(f.s.id)
        if (!ex) {
          if (!login || !pass) throw new HttpErr(400, 'Нужны логин и пароль')
          if (await st.userGet(login)) throw new HttpErr(409, 'Такой логин уже занят', 'taken')
          await st.userPut({ login, role: 'student', ph: await hashPass(pass), pv: 1, name: f.s.name, class_id: f.c.id,
            student_id: f.s.id, must_change: false, fails: 0, lock_until: 0 })
          return { s: 200, b: { ok: true, login } }
        }
        if (login && login !== ex.login) {
          if (await st.userGet(login)) throw new HttpErr(409, 'Такой логин уже занят', 'taken')
          await st.userRename(ex.login, login)
          ex.login = login
          ex.pv++
        }
        if (pass) { ex.ph = await hashPass(pass); ex.pv++; ex.fails = 0; ex.lock_until = 0 }
        ex.name = f.s.name
        await st.userPut(ex)
        return { s: 200, b: { ok: true, login: ex.login } }
      }
      case 'bulkUsers': {
        await teacher()
        const items = Array.isArray(b.items) ? b.items.slice(0, 15) : []
        const { data } = await st.stateGet()
        const out: any[] = []
        for (const it of items) {
          const sid = String(it && it.student_id || '')
          try {
            const f = findStudent(data, String(it.class_id || ''), sid)
            if (!f) throw new HttpErr(404, 'Нет в сохранённом журнале')
            const login = norm(it.login), pass = String(it.password || '')
            if (!okLogin(login) || !okPass(pass)) throw new HttpErr(400, 'Плохой логин или пароль')
            if (await st.userByStudent(sid)) throw new HttpErr(409, 'Доступ уже есть')
            if (await st.userGet(login)) throw new HttpErr(409, 'Логин занят', 'taken')
            await st.userPut({ login, role: 'student', ph: await hashPass(pass), pv: 1, name: f.s.name, class_id: f.c.id,
              student_id: sid, must_change: false, fails: 0, lock_until: 0 })
            out.push({ student_id: sid, ok: true, login })
          } catch (e) {
            if (!(e instanceof HttpErr)) throw e
            out.push({ student_id: sid, ok: false, error: e.message, code: e.code })
          }
        }
        return { s: 200, b: { results: out } }
      }
      case 'delUser': {
        await teacher()
        const u = await st.userGet(norm(b.login))
        if (!u || u.role !== 'student') throw new HttpErr(404, 'Такого ученика нет')
        await st.userDel(u.login)
        return { s: 200, b: { ok: true } }
      }
      case 'chpass': {
        const u = await who(true)
        lockCheck(u)
        if (!(await checkPass(String(b.current || ''), u.ph))) {
          u.fails++
          if (u.fails >= 6) { u.lock_until = now + 10 * 60000; u.fails = 0 }
          await st.userPut(u)
          throw new HttpErr(403, 'Текущий пароль неверный', 'bad')
        }
        const wasMust = u.must_change
        const nl = b.new_login ? norm(b.new_login) : ''
        const np = b.new_password ? String(b.new_password) : ''
        if (!nl && !np) throw new HttpErr(400, 'Нечего менять')
        if (np && !okPass(np)) throw new HttpErr(400, 'Пароль: от 6 до 72 знаков')
        if (nl && nl !== u.login) {
          if (u.role !== 'teacher') throw new HttpErr(403, 'Логин ученику меняет учитель')
          if (!okLogin(nl)) throw new HttpErr(400, 'Логин: от 3 до 32 знаков, буквы, цифры, точка, дефис, подчёркивание')
          if (await st.userGet(nl)) throw new HttpErr(409, 'Такой логин уже занят', 'taken')
          await st.userRename(u.login, nl)
          u.login = nl
        }
        if (np) u.ph = await hashPass(np)
        u.pv++
        u.must_change = false
        u.fails = 0
        u.lock_until = 0
        await st.userPut(u)
        const extra: any = { ok: true }
        if (u.role === 'teacher' && (wasMust || b.recovery)) {
          const code = recCode()
          await st.cfgSet('rec', await hashPass(recNorm(code)))
          extra.recovery = code
        }
        return { s: 200, b: await session(u, extra) }
      }
      case 'recover': {
        const u = await st.userGet(norm(b.login))
        if (!u || u.role !== 'teacher') return await miss(null)
        lockCheck(u)
        const rec = await st.cfgGet('rec')
        if (!rec || !(await checkPass(recNorm(b.code), rec))) return await miss(u)
        const np = String(b.new_password || '')
        if (!okPass(np)) throw new HttpErr(400, 'Пароль: от 6 до 72 знаков')
        u.ph = await hashPass(np)
        u.pv++
        u.must_change = false
        u.fails = 0
        u.lock_until = 0
        await st.userPut(u)
        const code = recCode()
        await st.cfgSet('rec', await hashPass(recNorm(code)))
        return { s: 200, b: await session(u, { ok: true, recovery: code }) }
      }
      case 'fput': {
        await teacher()
        const name = String(b.name || '').slice(0, 120)
        const ext = (name.split('.').pop() || '').toLowerCase()
        const type = FILE_TYPES[ext]
        if (!type) throw new HttpErr(400, 'Такой формат не принимается. Подойдут PDF, фото, текст и видео.')
        const data = String(b.data || '')
        if (!data || data.length > FILE_MAX_B64 || !/^[A-Za-z0-9+/=]+$/.test(data)) throw new HttpErr(413, 'Файл больше 4 МБ или повреждён')
        const id = rid(16)
        await st.filePut({ id, name, type, size: Math.floor(data.length * 3 / 4), data, at: now })
        return { s: 200, b: { id, name, type } }
      }
      case 'fget': {
        await who()
        const f = await st.fileGet(String(b.id || ''))
        if (!f) throw new HttpErr(404, 'Файл не найден')
        return { s: 200, b: { name: f.name, type: f.type, data: f.data } }
      }
      default:
        throw new HttpErr(400, 'Неизвестное действие')
    }
  } catch (e) {
    if (e instanceof HttpErr) return { s: e.s, b: { error: e.message, code: e.code } }
    throw e
  }
}
// ==PURE-END==

const D = (globalThis as any).Deno
if (D && D.serve) {
  const { createClient } = await import('npm:@supabase/supabase-js@2')
  const db: any = createClient(D.env.get('SUPABASE_URL')!, D.env.get('SUPABASE_SERVICE_ROLE_KEY')!, {
    auth: { persistSession: false, autoRefreshToken: false },
  })
  const cors = {
    'Access-Control-Allow-Origin': '*',
    'Access-Control-Allow-Headers': 'authorization, x-client-info, apikey, content-type',
    'Access-Control-Allow-Methods': 'POST, OPTIONS',
  }
  const J = (b: unknown, s = 200) =>
    new Response(JSON.stringify(b), { status: s, headers: { ...cors, 'Content-Type': 'application/json' } })
  const chk = (r: any) => { if (r.error) throw new Error(r.error.message) ; return r.data }
  const toU = (r: any): U | null => r ? ({ login: r.login, role: r.role, ph: r.ph, pv: r.pv, name: r.name || '',
    class_id: r.class_id, student_id: r.student_id, must_change: !!r.must_change, fails: r.fails || 0, lock_until: Number(r.lock_until) || 0 }) : null
  const store: Store = {
    cfgGet: async (k) => (chk(await db.from('sch_cfg').select('v').eq('k', k).maybeSingle()) || {}).v ?? null,
    cfgAdd: async (k, v) => { chk(await db.from('sch_cfg').upsert({ k, v }, { onConflict: 'k', ignoreDuplicates: true })) },
    cfgSet: async (k, v) => { chk(await db.from('sch_cfg').upsert({ k, v }, { onConflict: 'k' })) },
    userGet: async (l) => toU(chk(await db.from('sch_users').select('*').eq('login', l).maybeSingle())),
    userByStudent: async (s) => toU(chk(await db.from('sch_users').select('*').eq('student_id', s).maybeSingle())),
    userPut: async (u) => { chk(await db.from('sch_users').upsert(u, { onConflict: 'login' })) },
    userRename: async (o, n) => { chk(await db.from('sch_users').update({ login: n }).eq('login', o)) },
    userDel: async (l) => { chk(await db.from('sch_users').delete().eq('login', l)) },
    userList: async () => (chk(await db.from('sch_users').select('*')) || []).map(toU),
    stateGet: async () => {
      const r = chk(await db.from('sch_state').select('data,rev').eq('id', 1).maybeSingle())
      return r ? { data: r.data, rev: r.rev } : { data: { v: 1, title: 'Русский язык', classes: [] }, rev: 1 }
    },
    stateSave: async (data, rev) => {
      const r = chk(await db.from('sch_state').update({ data, rev: rev + 1, updated_at: new Date().toISOString() }).eq('id', 1).eq('rev', rev).select('rev'))
      return !!(r && r.length)
    },
    fileGet: async (id) => chk(await db.from('sch_files').select('name,type,data').eq('id', id).maybeSingle()),
    filePut: async (f) => { chk(await db.from('sch_files').insert({ id: f.id, name: f.name, type: f.type, size: f.size, data: f.data, at: f.at })) },
    fileList: async () => (chk(await db.from('sch_files').select('id,at')) || []).map((r: any) => ({ id: r.id, at: Number(r.at) })),
    fileDel: async (ids) => { chk(await db.from('sch_files').delete().in('id', ids)) },
  }
  D.serve(async (req: Request) => {
    if (req.method === 'OPTIONS') return new Response('ok', { headers: cors })
    if (req.method !== 'POST') return J({ error: 'Только POST' }, 405)
    let b: any
    try { b = JSON.parse(await req.text()) } catch (_) { return J({ error: 'Некорректный запрос' }, 400) }
    try {
      const r = await handle(store, b, Date.now())
      return J(r.b, r.s)
    } catch (e) {
      console.error('school error', e)
      return J({ error: 'Ошибка сервера. Попробуйте ещё раз.' }, 500)
    }
  })
}
