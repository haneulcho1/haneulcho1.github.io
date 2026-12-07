-- =====================================================================
--  하늘초 읽걷쓰 · Supabase 설치 코드
--  Supabase 화면의 SQL Editor에 이 파일 내용을 통째로 붙여넣고 Run을 누르세요.
--  여러 번 실행해도 기존 기록은 지워지지 않아요.
--
--  [보안 구조]
--  · 학생 기록은 rws 라는 비공개 영역에 저장돼요. 웹에서 표를 직접 읽거나 쓸 수 없어요.
--  · 웹앱은 아래의 rws_ 로 시작하는 서버 기능만 부를 수 있고,
--    각 기능은 로그인 열쇠(token)를 확인한 뒤 '자기 반·자기 것'만 다루게 해요.
--  · 비밀번호는 암호화(bcrypt)해서 저장해요.
-- =====================================================================

create extension if not exists pgcrypto with schema extensions;
create schema if not exists rws;
revoke all on schema rws from public;
revoke all on schema rws from anon, authenticated;

-- ---------- 표 ----------
create table if not exists rws.settings(k text primary key, v text not null);
create table if not exists rws.teachers(cls text primary key, pw_hash text not null, created_at timestamptz not null default now());
create table if not exists rws.students(
  sid text primary key,
  name text not null,
  cls text not null,
  pin_hash text not null,
  data jsonb not null default '{}'::jsonb,
  m_key text, m_w int not null default 0, m_r int not null default 0, m_wr int not null default 0,
  w_key text, w_pts int not null default 0,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now());
create index if not exists students_cls on rws.students(cls);
create table if not exists rws.sessions(token text primary key, role text not null, sid text, cls text not null, exp timestamptz not null);
create table if not exists rws.fails(k text primary key, n int not null default 0, until timestamptz);
create table if not exists rws.posts(
  id bigserial primary key,
  sid text not null references rws.students(sid) on delete cascade,
  cls text not null, d date not null, data jsonb not null,
  created_at timestamptz not null default now());
create index if not exists posts_cls on rws.posts(cls, id desc);
create table if not exists rws.reviews(
  id bigserial primary key,
  sid text not null references rws.students(sid) on delete cascade,
  cls text not null, d date not null, data jsonb not null);
create table if not exists rws.stamp_reqs(
  id bigserial primary key,
  sid text not null references rws.students(sid) on delete cascade,
  cls text not null, spot text not null, img text, note text, d date not null,
  status text not null default 'pending', reason text, seen boolean not null default false, done date);
create table if not exists rws.highfives(
  fr text not null references rws.students(sid) on delete cascade,
  to_sid text not null references rws.students(sid) on delete cascade,
  d date not null, primary key(fr, to_sid, d));
create table if not exists rws.anthologies(id bigserial primary key, cls text not null, title text not null, month text not null, d date not null, posts jsonb not null);
create table if not exists rws.book_lists(cls text primary key, books jsonb not null);

-- 표는 웹에서 직접 열 수 없어요 (서버 기능으로만 접근)
revoke all on all tables in schema rws from public, anon, authenticated;
revoke all on all sequences in schema rws from public, anon, authenticated;

-- ---------- 도우미 ----------
create or replace function rws.today() returns date language sql stable
as $$ select (now() at time zone 'Asia/Seoul')::date $$;

create or replace function rws.cls_of(p_sid text) returns text language sql immutable
as $$ select substr(p_sid,1,1) || '-' || (substr(p_sid,2,2)::int)::text $$;

create or replace function rws.min_chars(p_sid text) returns int language sql immutable
as $$ select case when substr(p_sid,1,1)::int >= 5 then 50 when substr(p_sid,1,1)::int >= 3 then 30 else 10 end $$;

create or replace function rws.sess(p_token text) returns rws.sessions
language plpgsql security definer set search_path = rws, extensions, public as $$
declare s rws.sessions;
begin
  select * into s from rws.sessions where token = p_token and exp > now();
  if not found then raise exception 'SESSION'; end if;
  return s;
end $$;

create or replace function rws.new_session(p_role text, p_sid text, p_cls text) returns jsonb
language plpgsql security definer set search_path = rws, extensions, public as $$
declare tok text := encode(extensions.gen_random_bytes(24), 'hex');
begin
  delete from rws.sessions where exp < now();
  insert into rws.sessions(token, role, sid, cls, exp)
  values (tok, p_role, p_sid, p_cls, now() + case when p_role = 'teacher' then interval '7 days' else interval '1 day' end);
  return jsonb_build_object('token', tok, 'role', p_role, 'sid', p_sid, 'cls', p_cls);
end $$;

-- 비밀번호 5번 틀리면 10분 잠금
create or replace function rws.locked(p_k text) returns boolean language sql stable
as $$ select exists(select 1 from rws.fails where k = p_k and until > now()) $$;

create or replace function rws.fail(p_k text) returns void language plpgsql as $$
begin
  insert into rws.fails(k, n) values (p_k, 1)
  on conflict (k) do update set n = case when rws.fails.until is not null and rws.fails.until < now() then 1 else rws.fails.n + 1 end,
                                until = case when (case when rws.fails.until is not null and rws.fails.until < now() then 1 else rws.fails.n + 1 end) >= 5
                                             then now() + interval '10 minutes' else null end;
end $$;

create or replace function rws.meaningful(t text) returns boolean language sql immutable
as $$ select coalesce(t,'') ~ '[가-힣A-Za-z0-9]' $$;

-- 관리자용: 선생님 가입 코드 정하기 (SQL Editor에서만 실행할 수 있어요)
create or replace function rws.set_join_code(p_code text) returns text language plpgsql as $$
begin
  if length(coalesce(p_code,'')) < 6 then raise exception '가입 코드는 6자 이상으로 정해 주세요'; end if;
  insert into rws.settings(k, v) values ('join', extensions.crypt(p_code, extensions.gen_salt('bf')))
  on conflict (k) do update set v = excluded.v;
  return '선생님 가입 코드를 저장했어요';
end $$;

-- ---------- 로그인 ----------
create or replace function public.rws_login(p_role text, p_id text, p_name text, p_pin text) returns jsonb
language plpgsql security definer set search_path = rws, extensions, public as $$
declare st rws.students; t rws.teachers; v_k text := p_role || ':' || coalesce(p_id,'');
begin
  if rws.locked(v_k) then return jsonb_build_object('error','LOCKED'); end if;
  if p_role = 'teacher' then
    select * into t from rws.teachers where cls = p_id;
    if not found then return jsonb_build_object('needSetup', true); end if;
    if t.pw_hash <> extensions.crypt(coalesce(p_pin,''), t.pw_hash) then
      perform rws.fail(v_k); return jsonb_build_object('error','WRONG');
    end if;
    delete from rws.fails where k = v_k;
    return rws.new_session('teacher', null, t.cls);
  end if;
  if p_role not in ('student','parent') then return jsonb_build_object('error','ROLE'); end if;
  if coalesce(p_id,'') !~ '^[1-6](0[1-9]|1[0-5])([0-3][0-9]|40)$' then return jsonb_build_object('error','ID'); end if;
  select * into st from rws.students where sid = p_id;
  if not found then
    if p_role = 'student' then return jsonb_build_object('needSignup', true); end if;
    return jsonb_build_object('error','NOACCOUNT');
  end if;
  if st.name <> regexp_replace(coalesce(p_name,''), '\s', '', 'g') or st.pin_hash <> extensions.crypt(coalesce(p_pin,''), st.pin_hash) then
    perform rws.fail(v_k); return jsonb_build_object('error','WRONG');
  end if;
  delete from rws.fails where k = v_k;
  return rws.new_session(p_role, st.sid, st.cls);
end $$;

create or replace function public.rws_signup(p_sid text, p_name text, p_pin text) returns jsonb
language plpgsql security definer set search_path = rws, extensions, public as $$
declare nm text := regexp_replace(coalesce(p_name,''), '\s', '', 'g');
begin
  if coalesce(p_sid,'') !~ '^[1-6](0[1-9]|1[0-5])([0-3][0-9]|40)$' then return jsonb_build_object('error','ID'); end if;
  if nm !~ '^[가-힣A-Za-z]{2,10}$' then return jsonb_build_object('error','NAME'); end if;
  if coalesce(p_pin,'') !~ '^[0-9]{4}$' then return jsonb_build_object('error','PIN'); end if;
  if exists(select 1 from rws.students where sid = p_sid) then return jsonb_build_object('error','EXISTS'); end if;
  insert into rws.students(sid, name, cls, pin_hash, data)
  values (p_sid, nm, rws.cls_of(p_sid), extensions.crypt(p_pin, extensions.gen_salt('bf')),
          '{"steps":{},"stamps":{},"missions":{},"reading":[],"walkMin":{},"inv":[],"eq":{},"spent":0,"bonus":0,"bossClaim":{}}'::jsonb);
  return rws.new_session('student', p_sid, rws.cls_of(p_sid));
end $$;

create or replace function public.rws_teacher_setup(p_cls text, p_code text, p_pw text) returns jsonb
language plpgsql security definer set search_path = rws, extensions, public as $$
declare jc text; v_k text := 'join:' || coalesce(p_cls,'');
begin
  if rws.locked(v_k) then return jsonb_build_object('error','LOCKED'); end if;
  if coalesce(p_cls,'') !~ '^[1-6]-([1-9]|1[0-5])$' then return jsonb_build_object('error','CLS'); end if;
  select v into jc from rws.settings where k = 'join';
  if jc is null then return jsonb_build_object('error','NOJOIN'); end if;
  if jc <> extensions.crypt(coalesce(p_code,''), jc) then perform rws.fail(v_k); return jsonb_build_object('error','JOIN'); end if;
  if length(coalesce(p_pw,'')) < 6 then return jsonb_build_object('error','PW6'); end if;
  if exists(select 1 from rws.teachers where cls = p_cls) then return jsonb_build_object('error','TEXISTS'); end if;
  insert into rws.teachers(cls, pw_hash) values (p_cls, extensions.crypt(p_pw, extensions.gen_salt('bf')));
  return rws.new_session('teacher', null, p_cls);
end $$;

create or replace function public.rws_logout(p_token text) returns jsonb
language sql security definer set search_path = rws, extensions, public as $$
  delete from rws.sessions where token = p_token returning jsonb_build_object('ok', true)
$$;

-- ---------- 불러오기 ----------
create or replace function rws.board() returns jsonb language sql stable security definer set search_path = rws, extensions, public as $$
  select coalesce(jsonb_agg(jsonb_build_object('cls', cls, 'n', n, 'w', w, 'r', r, 'wr', wr)), '[]'::jsonb)
  from (select cls, count(*) n,
          sum(case when m_key = to_char(rws.today(),'YYYY-MM') then m_w else 0 end) w,
          sum(case when m_key = to_char(rws.today(),'YYYY-MM') then m_r else 0 end) r,
          sum(case when m_key = to_char(rws.today(),'YYYY-MM') then m_wr else 0 end) wr
        from rws.students group by cls) x
$$;

create or replace function rws.post_json(p rws.posts, full_ boolean) returns jsonb language sql stable as $$
  select case when full_ then p.data else (p.data - 'cm') || jsonb_build_object('cm', '[]'::jsonb,
           'img', case when coalesce((p.data->>'photoOk')::boolean, true) then p.data->'img' else 'null'::jsonb end,
           'hasImg', coalesce(jsonb_typeof(p.data->'img'),'null') <> 'null') end
         || jsonb_build_object('id', p.id, 'sid', p.sid, 'd', p.d)
$$;

create or replace function public.rws_load(p_token text) returns jsonb
language plpgsql security definer set search_path = rws, extensions, public as $$
declare s rws.sessions; td date := rws.today(); res jsonb;
begin
  s := rws.sess(p_token);
  if s.role = 'teacher' then
    res := jsonb_build_object(
      'students', (select coalesce(jsonb_object_agg(sid, data || jsonb_build_object('name', name)), '{}'::jsonb) from rws.students where cls = s.cls),
      'posts', (select coalesce(jsonb_agg(rws.post_json(p, true) order by p.id), '[]'::jsonb) from rws.posts p where p.cls = s.cls),
      'reviews', (select coalesce(jsonb_agg(r.data || jsonb_build_object('id', r.id, 'sid', r.sid, 'd', r.d) order by r.id), '[]'::jsonb) from rws.reviews r where r.cls = s.cls),
      'stampReqs', (select coalesce(jsonb_agg(jsonb_build_object('id',q.id,'sid',q.sid,'spot',q.spot,'img',q.img,'note',q.note,'d',q.d,'status',q.status,'reason',q.reason,'seen',q.seen) order by q.id), '[]'::jsonb)
                    from rws.stamp_reqs q where q.cls = s.cls and (q.status = 'pending' or q.d > td - 60)),
      'highfives', (select coalesce(jsonb_agg(jsonb_build_object('from', h.fr, 'to', h.to_sid, 'd', h.d)), '[]'::jsonb)
                    from rws.highfives h join rws.students x on x.sid = h.fr where x.cls = s.cls and h.d > td - 14),
      'board', rws.board());
  elsif s.role = 'student' then
    res := jsonb_build_object(
      'students', (select coalesce(jsonb_object_agg(sid, data || jsonb_build_object('name', name)), '{}'::jsonb) from rws.students where cls = s.cls),
      'posts', (select coalesce(jsonb_agg(rws.post_json(p, p.sid = s.sid) order by p.id), '[]'::jsonb) from (
                  select * from rws.posts where cls = s.cls and (sid = s.sid or coalesce(data->>'share','true') <> 'false')
                  order by (sid = s.sid) desc, id desc limit 120) p),
      'reviews', (select coalesce(jsonb_agg(r.data || jsonb_build_object('id', r.id, 'sid', r.sid, 'd', r.d) order by r.id), '[]'::jsonb) from rws.reviews r where r.cls = s.cls),
      'stampReqs', (select coalesce(jsonb_agg(jsonb_build_object('id',q.id,'sid',q.sid,'spot',q.spot,'img',null,'note',q.note,'d',q.d,'status',q.status,'reason',q.reason,'seen',q.seen) order by q.id), '[]'::jsonb)
                    from rws.stamp_reqs q where q.sid = s.sid),
      'highfives', (select coalesce(jsonb_agg(jsonb_build_object('from', h.fr, 'to', h.to_sid, 'd', h.d)), '[]'::jsonb)
                    from rws.highfives h join rws.students x on x.sid = h.fr where x.cls = s.cls and h.d > td - 14),
      'board', rws.board());
  else -- parent: 자녀 기록만
    res := jsonb_build_object(
      'students', (select coalesce(jsonb_object_agg(sid, data || jsonb_build_object('name', name)), '{}'::jsonb) from rws.students where sid = s.sid),
      'posts', (select coalesce(jsonb_agg(rws.post_json(p, true) order by p.id), '[]'::jsonb) from rws.posts p where p.sid = s.sid),
      'reviews', (select coalesce(jsonb_agg(r.data || jsonb_build_object('id', r.id, 'sid', r.sid, 'd', r.d) order by r.id), '[]'::jsonb) from rws.reviews r where r.sid = s.sid),
      'stampReqs', '[]'::jsonb, 'highfives', '[]'::jsonb, 'board', '[]'::jsonb);
  end if;
  return res || jsonb_build_object(
    'me', jsonb_build_object('role', s.role, 'sid', s.sid, 'cls', s.cls),
    'today', td,
    'anthologies', (select coalesce(jsonb_agg(jsonb_build_object('id','a'||a.id,'cls',a.cls,'title',a.title,'month',a.month,'date',a.d,'posts',a.posts) order by a.id), '[]'::jsonb) from rws.anthologies a where a.cls = s.cls),
    'bookList', (select books from rws.book_lists where cls = s.cls));
end $$;

-- ---------- 학생 ----------
-- 꾸미기·미션 같은 가벼운 기록 저장 (걸음·스탬프·마일 보너스는 여기서 바꿀 수 없어요)
create or replace function public.rws_save_me(p_token text, p_inv jsonb, p_eq jsonb, p_spent int, p_missions_today jsonb, p_pts jsonb) returns jsonb
language plpgsql security definer set search_path = rws, extensions, public as $$
declare s rws.sessions; d jsonb; td text := to_char(rws.today(),'YYYY-MM-DD'); ms jsonb;
begin
  s := rws.sess(p_token);
  if s.role <> 'student' then return jsonb_build_object('error','ROLE'); end if;
  select data into d from rws.students where sid = s.sid for update;
  ms := coalesce(d->'missions','{}'::jsonb) - td;
  if jsonb_typeof(p_missions_today) = 'array' and jsonb_array_length(p_missions_today) > 0 then
    ms := ms || jsonb_build_object(td, (select coalesce(jsonb_agg(x), '[]'::jsonb) from (select x from jsonb_array_elements(p_missions_today) x limit 3) q));
  end if;
  d := d || jsonb_build_object('missions', ms,
         'inv', case when jsonb_typeof(p_inv) = 'array' then p_inv else coalesce(d->'inv','[]'::jsonb) end,
         'eq', case when jsonb_typeof(p_eq) = 'object' then p_eq else coalesce(d->'eq','{}'::jsonb) end,
         'spent', greatest(coalesce((d->>'spent')::int,0), least(coalesce(p_spent,0), 100000)));
  update rws.students set data = d, updated_at = now(),
    m_key = p_pts->>'mk', m_w = least(coalesce((p_pts->>'w')::int,0), 5000), m_r = least(coalesce((p_pts->>'r')::int,0), 5000), m_wr = least(coalesce((p_pts->>'wr')::int,0), 5000),
    w_key = p_pts->>'wk', w_pts = least(coalesce((p_pts->>'wp')::int,0), 5000)
  where sid = s.sid;
  return jsonb_build_object('ok', true);
end $$;

-- 걸음은 하루에 한 번만
create or replace function public.rws_steps(p_token text, p_steps int, p_minutes int) returns jsonb
language plpgsql security definer set search_path = rws, extensions, public as $$
declare s rws.sessions; d jsonb; td text := to_char(rws.today(),'YYYY-MM-DD');
begin
  s := rws.sess(p_token);
  if s.role <> 'student' then return jsonb_build_object('error','ROLE'); end if;
  select data into d from rws.students where sid = s.sid for update;
  if coalesce(d->'steps','{}'::jsonb) ? td then return jsonb_build_object('error','STEPS_DONE'); end if;
  if p_minutes is not null then
    if p_minutes < 1 or p_minutes > 180 then return jsonb_build_object('error','MIN'); end if;
    p_steps := p_minutes * 100;
  end if;
  if p_steps is null or p_steps < 0 or p_steps > 50000 then return jsonb_build_object('error','STEPS'); end if;
  d := jsonb_set(d, '{steps}', coalesce(d->'steps','{}'::jsonb) || jsonb_build_object(td, p_steps));
  if p_minutes is not null then d := jsonb_set(d, '{walkMin}', coalesce(d->'walkMin','{}'::jsonb) || jsonb_build_object(td, p_minutes)); end if;
  update rws.students set data = d, updated_at = now() where sid = s.sid;
  return jsonb_build_object('ok', true, 'steps', p_steps);
end $$;

create or replace function public.rws_reading(p_token text, p_title text, p_pages int) returns jsonb
language plpgsql security definer set search_path = rws, extensions, public as $$
declare s rws.sessions; d jsonb; td text := to_char(rws.today(),'YYYY-MM-DD'); today_sum int;
begin
  s := rws.sess(p_token);
  if s.role <> 'student' then return jsonb_build_object('error','ROLE'); end if;
  if not rws.meaningful(p_title) or length(p_title) > 40 then return jsonb_build_object('error','TITLE'); end if;
  if p_pages is null or p_pages < 1 or p_pages > 300 then return jsonb_build_object('error','PAGES'); end if;
  select data into d from rws.students where sid = s.sid for update;
  select coalesce(sum((e->>'p')::int),0) into today_sum from jsonb_array_elements(coalesce(d->'reading','[]'::jsonb)) e where e->>'d' = td;
  if today_sum + p_pages > 600 then return jsonb_build_object('error','PAGES_DAY'); end if;
  d := jsonb_set(d, '{reading}', coalesce(d->'reading','[]'::jsonb) || jsonb_build_array(jsonb_build_object('t', btrim(p_title), 'p', p_pages, 'd', td)));
  update rws.students set data = d, updated_at = now() where sid = s.sid;
  return jsonb_build_object('ok', true);
end $$;

create or replace function public.rws_post(p_token text, p_post jsonb) returns jsonb
language plpgsql security definer set search_path = rws, extensions, public as $$
declare s rws.sessions; x text := btrim(coalesce(p_post->>'x','')); k text := p_post->>'kind'; img text := p_post->>'img'; nid bigint;
begin
  s := rws.sess(p_token);
  if s.role <> 'student' then return jsonb_build_object('error','ROLE'); end if;
  if k not in ('관찰 기록','시','일기','독서 기록','자유 글') then return jsonb_build_object('error','KIND'); end if;
  if length(regexp_replace(x, '\s', '', 'g')) < rws.min_chars(s.sid) then return jsonb_build_object('error','SHORT'); end if;
  if length(x) > 1500 then return jsonb_build_object('error','LONG'); end if;
  if (select count(*) from rws.posts where sid = s.sid and d = rws.today()) >= 5 then return jsonb_build_object('error','POST_DAY'); end if;
  if exists(select 1 from rws.posts where sid = s.sid and regexp_replace(data->>'x','\s','','g') = regexp_replace(x,'\s','','g')) then return jsonb_build_object('error','DUP'); end if;
  if img is not null and (img not like 'data:image/jpeg;base64,%' or length(img) > 600000) then return jsonb_build_object('error','IMG'); end if;
  insert into rws.posts(sid, cls, d, data) values (s.sid, s.cls, rws.today(), jsonb_build_object(
    'kind', k, 'title', left(coalesce(p_post->>'title',''), 40), 'img', img,
    'emo', left(coalesce(p_post->>'emo','🌤️'), 8), 'bg', left(coalesce(p_post->>'bg',''), 120), 'x', x,
    'cm', '[]'::jsonb, 'book', true, 'share', coalesce((p_post->>'share')::boolean, true), 'stk', '{}'::jsonb,
    'photoOk', img is null)) returning id into nid;
  return jsonb_build_object('ok', true, 'id', nid);
end $$;

create or replace function public.rws_review(p_token text, p_title text, p_stars int, p_text text) returns jsonb
language plpgsql security definer set search_path = rws, extensions, public as $$
declare s rws.sessions;
begin
  s := rws.sess(p_token);
  if s.role <> 'student' then return jsonb_build_object('error','ROLE'); end if;
  if not rws.meaningful(p_title) or length(p_title) > 40 then return jsonb_build_object('error','TITLE'); end if;
  if length(regexp_replace(coalesce(p_text,''),'\s','','g')) < 10 or length(p_text) > 40 then return jsonb_build_object('error','REVIEW'); end if;
  if (select count(*) from rws.reviews where sid = s.sid and d = rws.today()) >= 5 then return jsonb_build_object('error','REVIEW_DAY'); end if;
  insert into rws.reviews(sid, cls, d, data) values (s.sid, s.cls, rws.today(),
    jsonb_build_object('t', btrim(p_title), 's', greatest(1, least(5, coalesce(p_stars,5))), 'x', btrim(p_text), 'likes', '[]'::jsonb));
  return jsonb_build_object('ok', true);
end $$;

create or replace function public.rws_like(p_token text, p_id bigint) returns jsonb
language plpgsql security definer set search_path = rws, extensions, public as $$
declare s rws.sessions; r rws.reviews; likes jsonb;
begin
  s := rws.sess(p_token);
  if s.role <> 'student' then return jsonb_build_object('error','ROLE'); end if;
  select * into r from rws.reviews where id = p_id and cls = s.cls for update;
  if not found then return jsonb_build_object('error','NOTFOUND'); end if;
  likes := coalesce(r.data->'likes','[]'::jsonb);
  if likes ? s.sid then likes := likes - s.sid; else likes := likes || to_jsonb(s.sid); end if;
  update rws.reviews set data = jsonb_set(data, '{likes}', likes) where id = p_id;
  return jsonb_build_object('ok', true);
end $$;

create or replace function public.rws_sticker(p_token text, p_post bigint, p_emo text) returns jsonb
language plpgsql security definer set search_path = rws, extensions, public as $$
declare s rws.sessions; p rws.posts; arr jsonb; added boolean;
begin
  s := rws.sess(p_token);
  if s.role <> 'student' then return jsonb_build_object('error','ROLE'); end if;
  if p_emo not in ('👏','🌟','💖','🤣') then return jsonb_build_object('error','EMO'); end if;
  select * into p from rws.posts where id = p_post and cls = s.cls for update;
  if not found or p.sid = s.sid then return jsonb_build_object('error','NOTFOUND'); end if;
  arr := coalesce(p.data->'stk'->p_emo, '[]'::jsonb);
  added := not (arr ? s.sid);
  arr := case when added then arr || to_jsonb(s.sid) else arr - s.sid end;
  update rws.posts set data = jsonb_set(data, '{stk}', coalesce(data->'stk','{}'::jsonb) || jsonb_build_object(p_emo, arr)) where id = p_post;
  update rws.students set data = jsonb_set(data, '{bonus}', to_jsonb(greatest(0, coalesce((data->>'bonus')::int,0) + case when added then 2 else -2 end))) where sid = p.sid;
  return jsonb_build_object('ok', true, 'added', added);
end $$;

create or replace function public.rws_highfive(p_token text, p_to text) returns jsonb
language plpgsql security definer set search_path = rws, extensions, public as $$
declare s rws.sessions;
begin
  s := rws.sess(p_token);
  if s.role <> 'student' then return jsonb_build_object('error','ROLE'); end if;
  if p_to = s.sid or not exists(select 1 from rws.students where sid = p_to and cls = s.cls) then return jsonb_build_object('error','NOTFOUND'); end if;
  insert into rws.highfives(fr, to_sid, d) values (s.sid, p_to, rws.today()) on conflict do nothing;
  if not found then return jsonb_build_object('error','HF_DONE'); end if;
  update rws.students set data = jsonb_set(data, '{bonus}', to_jsonb(coalesce((data->>'bonus')::int,0) + 5)) where sid in (s.sid, p_to);
  return jsonb_build_object('ok', true);
end $$;

create or replace function public.rws_boss_claim(p_token text, p_week text) returns jsonb
language plpgsql security definer set search_path = rws, extensions, public as $$
declare s rws.sessions; n int; dmg int; d jsonb;
begin
  s := rws.sess(p_token);
  if s.role <> 'student' then return jsonb_build_object('error','ROLE'); end if;
  select count(*), coalesce(sum(case when w_key = p_week then w_pts else 0 end),0) into n, dmg from rws.students where cls = s.cls;
  if dmg < greatest(4, n) * 35 then return jsonb_build_object('error','BOSS_ALIVE'); end if;
  select data into d from rws.students where sid = s.sid for update;
  if coalesce(d->'bossClaim','{}'::jsonb) ? p_week then return jsonb_build_object('error','CLAIMED'); end if;
  d := jsonb_set(d, '{bossClaim}', coalesce(d->'bossClaim','{}'::jsonb) || jsonb_build_object(p_week, true));
  d := jsonb_set(d, '{bonus}', to_jsonb(coalesce((d->>'bonus')::int,0) + 100));
  update rws.students set data = d where sid = s.sid;
  return jsonb_build_object('ok', true);
end $$;

create or replace function public.rws_stamp_req(p_token text, p_spot text, p_img text, p_note text) returns jsonb
language plpgsql security definer set search_path = rws, extensions, public as $$
declare s rws.sessions;
begin
  s := rws.sess(p_token);
  if s.role <> 'student' then return jsonb_build_object('error','ROLE'); end if;
  if p_spot !~ '^[a-z]{2,20}$' then return jsonb_build_object('error','SPOT'); end if;
  if p_img is null or p_img not like 'data:image/jpeg;base64,%' or length(p_img) > 600000 then return jsonb_build_object('error','IMG'); end if;
  if exists(select 1 from rws.stamp_reqs where sid = s.sid and spot = p_spot and status = 'pending') then return jsonb_build_object('error','PENDING'); end if;
  if (select count(*) from rws.stamp_reqs where sid = s.sid and d = rws.today()) >= 5 then return jsonb_build_object('error','STAMP_DAY'); end if;
  insert into rws.stamp_reqs(sid, cls, spot, img, note, d) values (s.sid, s.cls, p_spot, p_img, left(coalesce(p_note,''), 40), rws.today());
  return jsonb_build_object('ok', true);
end $$;

create or replace function public.rws_seen(p_token text) returns jsonb
language plpgsql security definer set search_path = rws, extensions, public as $$
declare s rws.sessions;
begin
  s := rws.sess(p_token);
  update rws.stamp_reqs set seen = true where sid = s.sid and status <> 'pending';
  return jsonb_build_object('ok', true);
end $$;

-- ---------- 학부모 · 선생님 댓글 ----------
create or replace function public.rws_comment(p_token text, p_post bigint, p_text text) returns jsonb
language plpgsql security definer set search_path = rws, extensions, public as $$
declare s rws.sessions; p rws.posts; who text;
begin
  s := rws.sess(p_token);
  if s.role not in ('parent','teacher') then return jsonb_build_object('error','ROLE'); end if;
  if not rws.meaningful(p_text) or length(p_text) > 100 then return jsonb_build_object('error','TEXT'); end if;
  select * into p from rws.posts where id = p_post for update;
  if not found or (s.role = 'parent' and p.sid <> s.sid) or (s.role = 'teacher' and p.cls <> s.cls) then return jsonb_build_object('error','NOTFOUND'); end if;
  who := case when s.role = 'teacher' then '담임 선생님' else (select name from rws.students where sid = s.sid) || ' 보호자' end;
  update rws.posts set data = jsonb_set(data, '{cm}', coalesce(data->'cm','[]'::jsonb) || jsonb_build_array(jsonb_build_object(
    'role', s.role, 'from', who, 'x', btrim(p_text), 'd', to_char(rws.today(),'YYYY-MM-DD')))) where id = p_post;
  return jsonb_build_object('ok', true);
end $$;

-- ---------- 선생님 ----------
create or replace function rws.teacher(p_token text) returns rws.sessions
language plpgsql security definer set search_path = rws, extensions, public as $$
declare s rws.sessions;
begin
  s := rws.sess(p_token);
  if s.role <> 'teacher' then raise exception 'ROLE'; end if;
  return s;
end $$;

create or replace function public.rws_t_stamp(p_token text, p_id bigint, p_ok boolean, p_reason text) returns jsonb
language plpgsql security definer set search_path = rws, extensions, public as $$
declare s rws.sessions := rws.teacher(p_token); q rws.stamp_reqs;
begin
  select * into q from rws.stamp_reqs where id = p_id and cls = s.cls and status = 'pending' for update;
  if not found then return jsonb_build_object('error','NOTFOUND'); end if;
  if p_ok then
    update rws.stamp_reqs set status = 'ok', seen = false, done = rws.today() where id = p_id;
    update rws.students set data = jsonb_set(data, '{stamps}', coalesce(data->'stamps','{}'::jsonb) || jsonb_build_object(q.spot, to_char(rws.today(),'YYYY-MM-DD'))) where sid = q.sid;
  else
    update rws.stamp_reqs set status = 'no', seen = false, reason = left(coalesce(p_reason,''), 40) where id = p_id;
  end if;
  return jsonb_build_object('ok', true);
end $$;

create or replace function public.rws_t_post(p_token text, p_id bigint, p_book boolean, p_photo text) returns jsonb
language plpgsql security definer set search_path = rws, extensions, public as $$
declare s rws.sessions := rws.teacher(p_token);
begin
  if not exists(select 1 from rws.posts where id = p_id and cls = s.cls) then return jsonb_build_object('error','NOTFOUND'); end if;
  if p_book is not null then update rws.posts set data = jsonb_set(data, '{book}', to_jsonb(p_book)) where id = p_id; end if;
  if p_photo = 'ok' then update rws.posts set data = jsonb_set(data, '{photoOk}', 'true'::jsonb) where id = p_id; end if;
  if p_photo = 'del' then update rws.posts set data = data || '{"img":null,"photoOk":true}'::jsonb where id = p_id; end if;
  return jsonb_build_object('ok', true);
end $$;

create or replace function public.rws_t_book_many(p_token text, p_ids jsonb, p_book boolean) returns jsonb
language plpgsql security definer set search_path = rws, extensions, public as $$
declare s rws.sessions := rws.teacher(p_token);
begin
  update rws.posts set data = jsonb_set(data, '{book}', to_jsonb(p_book))
  where cls = s.cls and id in (select (value)::bigint from jsonb_array_elements_text(p_ids));
  return jsonb_build_object('ok', true);
end $$;

create or replace function public.rws_t_publish(p_token text, p_title text) returns jsonb
language plpgsql security definer set search_path = rws, extensions, public as $$
declare s rws.sessions := rws.teacher(p_token); ps jsonb; nid bigint;
begin
  select coalesce(jsonb_agg(jsonb_build_object('who', st.name, 'kind', p.data->>'kind', 'title', coalesce(p.data->>'title',''),
           'img', case when coalesce((p.data->>'photoOk')::boolean, true) then p.data->'img' else 'null'::jsonb end,
           'emo', p.data->>'emo', 'bg', p.data->>'bg', 'x', p.data->>'x', 'd', p.d) order by p.d, p.id), '[]'::jsonb)
    into ps from rws.posts p join rws.students st on st.sid = p.sid
   where p.cls = s.cls and coalesce((p.data->>'book')::boolean, false);
  if jsonb_array_length(ps) = 0 then return jsonb_build_object('error','EMPTY'); end if;
  insert into rws.anthologies(cls, title, month, d, posts)
  values (s.cls, left(coalesce(nullif(btrim(p_title),''), to_char(rws.today(),'FMMM') || '월 읽걷쓰 문집'), 30), to_char(rws.today(),'YYYY-MM'), rws.today(), ps)
  returning id into nid;
  return jsonb_build_object('ok', true, 'id', 'a' || nid, 'count', jsonb_array_length(ps));
end $$;

create or replace function public.rws_t_anth_del(p_token text, p_id text) returns jsonb
language plpgsql security definer set search_path = rws, extensions, public as $$
declare s rws.sessions := rws.teacher(p_token);
begin
  delete from rws.anthologies where cls = s.cls and 'a' || id = p_id;
  return jsonb_build_object('ok', true);
end $$;

create or replace function public.rws_t_books(p_token text, p_books jsonb) returns jsonb
language plpgsql security definer set search_path = rws, extensions, public as $$
declare s rws.sessions := rws.teacher(p_token);
begin
  if p_books is null or jsonb_typeof(p_books) <> 'array' then
    delete from rws.book_lists where cls = s.cls;
  else
    if jsonb_array_length(p_books) > 40 then return jsonb_build_object('error','BOOKS40'); end if;
    insert into rws.book_lists(cls, books) values (s.cls, p_books) on conflict (cls) do update set books = excluded.books;
  end if;
  return jsonb_build_object('ok', true);
end $$;

create or replace function public.rws_t_reset_pin(p_token text, p_sid text) returns jsonb
language plpgsql security definer set search_path = rws, extensions, public as $$
declare s rws.sessions := rws.teacher(p_token);
begin
  update rws.students set pin_hash = extensions.crypt('0000', extensions.gen_salt('bf')) where sid = p_sid and cls = s.cls;
  delete from rws.fails where k in ('student:' || p_sid, 'parent:' || p_sid);
  return jsonb_build_object('ok', true);
end $$;

create or replace function public.rws_t_reset_steps(p_token text, p_sid text) returns jsonb
language plpgsql security definer set search_path = rws, extensions, public as $$
declare s rws.sessions := rws.teacher(p_token); td text := to_char(rws.today(),'YYYY-MM-DD');
begin
  update rws.students set data = data || jsonb_build_object('steps', coalesce(data->'steps','{}'::jsonb) - td, 'walkMin', coalesce(data->'walkMin','{}'::jsonb) - td)
  where sid = p_sid and cls = s.cls;
  return jsonb_build_object('ok', found);
end $$;

create or replace function public.rws_t_delete_student(p_token text, p_sid text) returns jsonb
language plpgsql security definer set search_path = rws, extensions, public as $$
declare s rws.sessions := rws.teacher(p_token);
begin
  delete from rws.sessions where sid = p_sid;
  delete from rws.students where sid = p_sid and cls = s.cls;
  return jsonb_build_object('ok', found);
end $$;

create or replace function public.rws_t_pw(p_token text, p_pw text) returns jsonb
language plpgsql security definer set search_path = rws, extensions, public as $$
declare s rws.sessions := rws.teacher(p_token);
begin
  if length(coalesce(p_pw,'')) < 6 then return jsonb_build_object('error','PW6'); end if;
  update rws.teachers set pw_hash = extensions.crypt(p_pw, extensions.gen_salt('bf')) where cls = s.cls;
  return jsonb_build_object('ok', true);
end $$;

-- ---------- 웹에서 부를 수 있는 기능만 열어 주기 ----------
do $$
declare f record;
begin
  -- rws 안의 내부 기능은 웹에서 부를 수 없어요
  for f in select p.oid::regprocedure as sig from pg_proc p join pg_namespace n on n.oid = p.pronamespace where n.nspname = 'rws' loop
    execute format('revoke all on function %s from public, anon, authenticated', f.sig);
  end loop;
  -- public.rws_* 기능만 웹(anon)에서 부를 수 있어요
  for f in select p.oid::regprocedure as sig from pg_proc p join pg_namespace n on n.oid = p.pronamespace where n.nspname = 'public' and p.proname like 'rws\_%' loop
    execute format('revoke all on function %s from public', f.sig);
    execute format('grant execute on function %s to anon, authenticated', f.sig);
  end loop;
end $$;

-- 설치 끝! 이어서 아래 한 줄의 '여기에-비밀-가입코드'를 선생님들만 아는 코드로 바꿔서 따로 실행하세요.
-- (이 줄은 깃허브에 올리지 마세요)
-- select rws.set_join_code('여기에-비밀-가입코드');
