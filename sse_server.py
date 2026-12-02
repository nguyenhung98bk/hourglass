#!/usr/bin/env python3
"""Server SSE cho đồng hồ cát (chỉ dùng thư viện chuẩn).

Chạy:   python3 sse_server.py                      (cổng 8787, múi giờ Asia/Ho_Chi_Minh)
        biến môi trường: TOKEN (khoá push của admin), PORT, TZ_NAME, ACCOUNTS_FILE, SESSION_HOURS

Tài khoản: file accounts.txt cạnh server, mỗi dòng một tài khoản, dòng bắt đầu bằng # là ghi chú:
        hung:matkhau123                            mật khẩu thô (tự sửa tay bằng editor là xong)
        lan:pbkdf2$200000$<salt>$<hash>            mật khẩu đã băm (an toàn hơn, do lệnh adduser tạo)
        python3 sse_server.py adduser <tên>        thêm / đổi mật khẩu, ghi dạng băm (hỏi mật khẩu 2 lần)
        python3 sse_server.py deluser <tên>        xoá tài khoản
        python3 sse_server.py users                liệt kê tên tài khoản
        Sửa file xong không cần restart server. Tên tài khoản không được chứa dấu ':'.

Client:
  1) POST /login   body {"user": "...", "password": "..."}   -> 200 {"token": "<phiên>", ...} | 401 sai | 429 thử sai quá nhiều
  2) GET  /events  header Authorization: Bearer <token phiên>  -> luồng SSE (chưa đăng nhập = 401)
     Mỗi sự kiện:  data: {"text": "...", "face": "happy", "time_display": 300}
     - text          nội dung bong bóng (tối đa 70 ký tự)
     - face          happy | cheer | open | heart | relax | star | smile   (mặc định open)
     - time_display  số GIÂY hiện tin (mặc định 30)

Lịch mặc định (SCHEDULE bên dưới): đúng giờ server tự gửi sự kiện cho mọi client đã đăng nhập và đang nối.
Client nối vào giữa khung giờ sẽ nhận ngay tin đang hiện, với time_display = số giây còn lại.

Push tay (chỉ admin): POST /push  header Authorization: Bearer <TOKEN>
        body JSON  {"text": "...", "face": "heart", "time_display": 20}
  POST /admin/reply   (Bearer <TOKEN>) {"user","text","face","time_display"} -> trả lời riêng 1 user

Chat (client -> admin):
  POST /chat          header Authorization: Bearer <token phiên>   body {"text": "..."}   (tối đa 200 ký tự, 1 tin/giây)
                      tên người gửi do server gán theo phiên đăng nhập, client không giả mạo được.
  GET  /admin/events  header Authorization: Bearer <TOKEN>          luồng SSE cho app admin: gửi lại lịch sử (tối đa 200 tin)
                      rồi tin mới:  data: {"id": "hung@2026-12-02 15:30:01", "time": "2026-12-02 15:30:01", "user": "hung", "text": "..."}
Lưu trữ: mỗi tài khoản một file chats/<tên>.txt, mỗi dòng "thời gian<TAB>nội dung", chỉ giữ 5 tin gần nhất của tài khoản đó.
"""
import collections, getpass, hashlib, hmac, json, os, queue, secrets, sys, tempfile, threading, time
from urllib.parse import quote, unquote
from datetime import datetime, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

try:
    from zoneinfo import ZoneInfo
except ImportError:
    ZoneInfo = None

TOKEN = os.environ.get('TOKEN', 'abc123')   # khoá push của admin (không còn dùng cho client)
PORT = int(os.environ.get('PORT', '8787'))
TZ_NAME = os.environ.get('TZ_NAME', 'Asia/Ho_Chi_Minh')
ACCOUNTS_FILE = os.environ.get('ACCOUNTS_FILE', os.path.join(os.path.dirname(os.path.abspath(__file__)), 'accounts.txt'))
SESSION_HOURS = float(os.environ.get('SESSION_HOURS', '24'))
PBKDF2_ITER = 200_000
MAX_FAILS, LOCK_SEC = 5, 300        # sai 5 lần liên tiếp từ cùng 1 IP -> khoá 5 phút
CHAT_DIR = os.environ.get('CHAT_DIR', os.path.join(os.path.dirname(os.path.abspath(__file__)), 'chats'))
CHAT_MAX_LEN, CHAT_KEEP = 200, 5            # mỗi tài khoản giữ 5 tin gần nhất
CHAT_MIN_GAP = float(os.environ.get('CHAT_MIN_GAP', '1.0'))
FAKE_NOW = os.environ.get('FAKE_NOW')   # HH:MM:SS, chỉ để test: giả lập giờ bắt đầu từ mốc này

# giờ, nội dung, face, time_display (giây)
SCHEDULE = [
    ('08:30', 'Chào buổi sáng, người đẹp ơi~',            'open',  10 * 60),
    ('11:25', 'Sắp nghỉ trưa rồi, ăn ngon nhé!',          'happy',  5 * 60),
    ('13:00', 'Chào buổi chiều! Nắng ghen với nụ cười em~', 'heart', 10 * 60),
    ('15:30', 'Nghỉ tí, uống gì ngọt ngọt nha!',          'relax',  2 * 60),
    ('17:00', 'Cố lên, sắp được về rồi!',                  'star',   1 * 60),
    ('17:30', 'Yê! Hết giờ rồi, về thôi nào!',             'cheer', 30 * 60),
]

clients, lock = [], threading.Lock()

# ---------------- tài khoản + phiên ----------------
def _lines():
    try:
        with open(ACCOUNTS_FILE, encoding='utf-8') as f:
            return f.read().splitlines()
    except FileNotFoundError:
        return []
    except OSError as e:
        print('! không đọc được %s: %s' % (ACCOUNTS_FILE, e), flush=True)
        return []

def load_accounts():
    """{tên: mật khẩu thô hoặc 'pbkdf2$iter$salt$hash'} từ accounts.txt."""
    users = {}
    for ln in _lines():
        if not ln.strip() or ln.lstrip().startswith('#') or ':' not in ln:
            continue
        name, secret = ln.split(':', 1)
        if name.strip():
            users[name.strip()] = secret
    return users

def _write_lines(lines):
    d = os.path.dirname(ACCOUNTS_FILE) or '.'
    fd, tmp = tempfile.mkstemp(dir=d, prefix='.accounts-')
    with os.fdopen(fd, 'w', encoding='utf-8') as f:
        f.write('\n'.join(lines) + '\n')
    os.chmod(tmp, 0o600)
    os.replace(tmp, ACCOUNTS_FILE)

def set_account(name, secret):
    """Thêm hoặc thay dòng của tài khoản, giữ nguyên các dòng khác (ghi chú, tài khoản khác)."""
    out, done = [], False
    for ln in _lines():
        if ':' in ln and not ln.lstrip().startswith('#') and ln.split(':', 1)[0].strip() == name:
            if not done: out.append('%s:%s' % (name, secret)); done = True
        else:
            out.append(ln)
    if not done: out.append('%s:%s' % (name, secret))
    _write_lines(out)

def del_account(name):
    lines = _lines()
    out = [ln for ln in lines if ln.lstrip().startswith('#') or ':' not in ln or ln.split(':', 1)[0].strip() != name]
    if len(out) == len(lines): return False
    _write_lines(out); return True

def hash_secret(password):
    salt = secrets.token_bytes(16)
    h = hashlib.pbkdf2_hmac('sha256', password.encode('utf-8'), salt, PBKDF2_ITER)
    return 'pbkdf2$%d$%s$%s' % (PBKDF2_ITER, salt.hex(), h.hex())

_DUMMY = hash_secret('dummy')

def check_password(user, password):
    secret = load_accounts().get(user)
    exists = secret is not None
    if not exists:
        secret = _DUMMY            # tài khoản không tồn tại vẫn tốn thời gian băm như thật
    if secret.startswith('pbkdf2$'):
        try:
            _, it, salt, hx = secret.split('$')
            h = hashlib.pbkdf2_hmac('sha256', password.encode('utf-8'), bytes.fromhex(salt), int(it))
            return hmac.compare_digest(h.hex(), hx) and exists
        except ValueError:
            return False
    return hmac.compare_digest(secret.encode('utf-8'), password.encode('utf-8')) and exists

sessions = {}                      # token -> (user, hết hạn)
fails = {}                         # ip -> (số lần sai, khoá đến)
auth_lock = threading.Lock()

def locked_until(ip):
    with auth_lock:
        n, until = fails.get(ip, (0, 0))
        return until if until > time.time() else 0

def note_login(ip, ok):
    with auth_lock:
        if ok:
            fails.pop(ip, None); return
        n, until = fails.get(ip, (0, 0))
        n = 1 if until and until <= time.time() else n + 1
        fails[ip] = (n, time.time() + LOCK_SEC if n >= MAX_FAILS else 0)

def new_session(user):
    tok = secrets.token_urlsafe(32)
    now_t = time.time()
    with auth_lock:
        for t in [t for t, (_, exp) in sessions.items() if exp < now_t]: del sessions[t]
        sessions[tok] = (user, now_t + SESSION_HOURS * 3600)
    return tok

def session_user(tok):
    with auth_lock:
        u = sessions.get(tok)
        return u[0] if u and u[1] > time.time() else None

def cli(argv):
    cmd = argv[0]
    users = load_accounts()
    if cmd == 'users':
        print('\n'.join(sorted(users)) or '(chưa có tài khoản nào)')
    elif cmd == 'adduser' and len(argv) == 2:
        if ':' in argv[1]: sys.exit('Tên tài khoản không được chứa dấu ":".')
        pw = getpass.getpass('Mật khẩu cho %s: ' % argv[1])
        if len(pw) < 4: sys.exit('Mật khẩu quá ngắn (tối thiểu 4 ký tự).')
        if pw != getpass.getpass('Nhập lại: '): sys.exit('Hai lần nhập không khớp.')
        set_account(argv[1], hash_secret(pw))
        print('Đã lưu tài khoản "%s" vào %s' % (argv[1], ACCOUNTS_FILE))
    elif cmd == 'deluser' and len(argv) == 2:
        if not del_account(argv[1]): sys.exit('Không có tài khoản "%s".' % argv[1])
        print('Đã xoá "%s".' % argv[1])
    else:
        sys.exit('Dùng: sse_server.py [adduser <tên> | deluser <tên> | users]')

_t0 = time.monotonic()
_tz = ZoneInfo(TZ_NAME) if ZoneInfo else None

def now():
    n = datetime.now(_tz)
    if FAKE_NOW:
        h, m, s = [int(x) for x in FAKE_NOW.split(':')] + [0, 0][:3 - len(FAKE_NOW.split(':'))]
        base = n.replace(hour=h, minute=m, second=s, microsecond=0)
        return base + timedelta(seconds=time.monotonic() - _t0)
    return n

def secs_of_day(t):
    return t.hour * 3600 + t.minute * 60 + t.second + t.microsecond / 1e6

# ---------------- chat ----------------
chat_lock = threading.Lock()
chat_by_user = {}                   # tên -> deque (tối đa CHAT_KEEP) các tin {id, time, user, text}
admins = []                         # hàng đợi của các app admin đang nối
last_chat = {}                      # tên -> thời điểm gửi gần nhất

def _chat_path(user):
    # quote(safe='') đổi cả '/' và '\\' thành %XX -> tên tài khoản lạ cũng không thoát ra khỏi thư mục chats/
    return os.path.join(CHAT_DIR, quote(user, safe='') + '.txt')

def _msg(user, t, text, d='in'):
    # dir: 'in' = user gửi admin, 'out' = admin trả lời user
    return {'id': '%s@%s%s' % (user, t, '' if d == 'in' else '/out'), 'time': t, 'user': user, 'dir': d, 'text': text}

def load_chat():
    try: names = os.listdir(CHAT_DIR)
    except OSError: return
    for fn in names:
        if not fn.endswith('.txt'): continue
        user = unquote(fn[:-4]); dq = collections.deque(maxlen=CHAT_KEEP)
        try:
            with open(os.path.join(CHAT_DIR, fn), encoding='utf-8') as f:
                for ln in f.read().splitlines():
                    parts = ln.split('\t', 2)
                    if len(parts) == 3 and parts[1] in ('in', 'out'):
                        dq.append(_msg(user, parts[0], parts[2], parts[1]))
                    elif len(parts) >= 2:                       # định dạng cũ: time\ttext
                        dq.append(_msg(user, parts[0], ln.split('\t', 1)[1]))
        except OSError:
            continue
        if dq: chat_by_user[user] = dq

def chat_history():
    """Tin của mọi tài khoản (mỗi người tối đa 5), xếp theo thời gian."""
    return sorted((m for dq in chat_by_user.values() for m in dq), key=lambda m: (m['time'], m['user']))

def _save_user(user):
    os.makedirs(CHAT_DIR, mode=0o700, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=CHAT_DIR, prefix='.tmp-')
    with os.fdopen(fd, 'w', encoding='utf-8') as f:
        f.write(''.join('%s\t%s\t%s\n' % (m['time'], m['dir'], m['text']) for m in chat_by_user[user]))
    os.chmod(tmp, 0o600)
    os.replace(tmp, _chat_path(user))

def add_chat(user, text, d='in'):
    with chat_lock:
        dq = chat_by_user.setdefault(user, collections.deque(maxlen=CHAT_KEEP))
        t = now().strftime('%Y-%m-%d %H:%M:%S')
        m = _msg(user, t, text, d); k = 2; base = m['id']
        while any(x['id'] == m['id'] for x in dq):
            m['id'] = '%s#%d' % (base, k); k += 1
        dq.append(m)                   # deque đầy thì tự bỏ tin cũ nhất
        try: _save_user(user)
        except OSError as e: print('! không ghi được %s: %s' % (_chat_path(user), e), flush=True)
        payload = 'data: %s\n\n' % json.dumps(m, ensure_ascii=False)
        for q in admins: q.put(payload)
        return m

# --- người dùng đang online + trả lời của admin ---
online = {}                         # tên -> danh sách hàng đợi đang nối
pending = {}                        # tên -> tin admin gửi khi user offline (giao khi user nối lại)
REPLY_MAX = 60
FACES = ('happy', 'cheer', 'open', 'heart', 'relax', 'star', 'smile')

def notify_admins(obj):
    payload = 'data: %s\n\n' % json.dumps(obj, ensure_ascii=False)
    with chat_lock:
        for q in admins: q.put(payload)

def user_list():
    names = set(load_accounts()) | set(chat_by_user)
    with lock: on = {u for u, qs in online.items() if qs}
    return [{'user': u, 'online': u in on} for u in sorted(names)]

def reply_event(text, face='smile', secs=30):
    return json.dumps({'text': 'Admin: ' + text, 'face': face, 'time_display': secs, 'from': 'admin'}, ensure_ascii=False)

def send_reply(user, text, face='smile', secs=30):
    """Gửi 1 user. Trả về True nếu user đang online, False nếu để chờ giao."""
    payload = 'data: %s\n\n' % reply_event(text, face, secs)
    with lock:
        qs = list(online.get(user, ()))
        if not qs:
            pending.setdefault(user, collections.deque(maxlen=CHAT_KEEP)).append(payload)
    for q in qs: q.put(payload)
    return bool(qs)

def clean_text(t):
    t = ''.join(' ' if ch in '\r\n\t' else ch for ch in str(t) if ch >= ' ' or ch in '\r\n\t')
    return ' '.join(t.split())[:CHAT_MAX_LEN]

def event_json(text, face, time_display):
    return json.dumps({'text': text, 'face': face, 'time_display': int(time_display)}, ensure_ascii=False)

def broadcast(payload):
    with lock:
        for q in clients: q.put('data: %s\n\n' % payload)
        return len(clients)

def active_event():
    """Tin trong lịch đang hiện lúc này (nếu có), với số giây còn lại."""
    t = secs_of_day(now())
    for hhmm, text, face, dur in reversed(SCHEDULE):
        h, m = hhmm.split(':')
        el = t - (int(h) * 3600 + int(m) * 60)
        if 0 <= el < dur:
            return event_json(text, face, max(3, dur - el))
    return None

def scheduler():
    fired = set()
    while True:
        n = now(); day = n.date()
        hhmm = n.strftime('%H:%M')
        for t, text, face, dur in SCHEDULE:
            if t == hhmm and (day, t) not in fired:
                fired.add((day, t))
                k = broadcast(event_json(text, face, dur))
                print('[%s] gửi "%s" (%ds) tới %d client' % (n.strftime('%H:%M:%S'), text, dur, k), flush=True)
        if len(fired) > 50: fired = {f for f in fired if f[0] == day}
        time.sleep(1)

class H(BaseHTTPRequestHandler):
    def _bearer(self):
        h = self.headers.get('Authorization', '')
        return h[7:] if h.startswith('Bearer ') else ''

    def _reply(self, code, body=None):
        data = (json.dumps(body, ensure_ascii=False) + '\n').encode('utf-8') if body is not None else b''
        self.send_response(code)
        if body is not None: self.send_header('Content-Type', 'application/json; charset=utf-8')
        self.send_header('Content-Length', str(len(data)))
        self.end_headers(); self.wfile.write(data)

    def _stream(self, label, first, group, glock, user=None):
        """Mở luồng SSE: gửi các dòng 'first', rồi chuyển tiếp mọi thứ đưa vào hàng đợi của nhóm 'group'."""
        self.send_response(200)
        self.send_header('Content-Type', 'text/event-stream')
        self.send_header('Cache-Control', 'no-cache')
        self.send_header('Connection', 'keep-alive')
        self.end_headers()
        q = queue.Queue()
        with glock: group.append(q)
        if user:
            with lock:
                online.setdefault(user, []).append(q)
                first = list(first) + list(pending.pop(user, ()))
            notify_admins({'type': 'presence', 'user': user, 'online': True})
        print('[%s] %s nối vào' % (now().strftime('%H:%M:%S'), label), flush=True)
        try:
            self.wfile.write(b': hello\n\n')
            for payload in first:
                self.wfile.write(payload.encode('utf-8'))
            self.wfile.flush()
            while True:
                try: msg = q.get(timeout=15)
                except queue.Empty: msg = ': ping\n\n'        # giữ kết nối sống
                self.wfile.write(msg.encode('utf-8')); self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError):
            pass
        finally:
            with glock: group.remove(q)
            if user:
                with lock:
                    online[user].remove(q); gone = not online[user]
                    if gone: del online[user]
                if gone: notify_admins({'type': 'presence', 'user': user, 'online': False})
            print('[%s] %s ngắt kết nối' % (now().strftime('%H:%M:%S'), label), flush=True)

    def do_GET(self):
        if self.path == '/events':
            user = session_user(self._bearer())
            if not user:
                return self._reply(401, {'error': 'chưa đăng nhập hoặc phiên hết hạn'})
            cur = active_event()   # nối giữa khung giờ -> thấy ngay tin đang hiện
            return self._stream(user, ['data: %s\n\n' % cur] if cur else [], clients, lock, user)
        if self.path == '/admin/events':
            ip = 'admin:' + self.client_address[0]
            wait = locked_until(ip)
            if wait:
                return self._reply(429, {'error': 'thử sai quá nhiều, đợi %d giây' % max(1, int(wait - time.time()))})
            ok = hmac.compare_digest(self._bearer().encode('utf-8'), TOKEN.encode('utf-8'))
            note_login(ip, ok)
            if not ok:
                return self._reply(401, {'error': 'sai khoá admin'})
            with chat_lock: history = ['data: %s\n\n' % json.dumps(m, ensure_ascii=False) for m in chat_history()]
            history.append('data: %s\n\n' % json.dumps({'type': 'users', 'users': user_list()}, ensure_ascii=False))
            return self._stream('ADMIN', history, admins, chat_lock)
        return self._reply(404)

    def do_POST(self):
        n = int(self.headers.get('Content-Length', 0) or 0)
        if n > 8192:
            return self._reply(413)
        body = self.rfile.read(n).decode('utf-8', 'replace')
        if self.path == '/login':
            return self._login(body)
        if self.path == '/chat':
            return self._chat(body)
        if self.path == '/admin/reply':
            return self._admin_reply(body)
        if self.path != '/push':
            return self._reply(404)
        if not hmac.compare_digest(self._bearer().encode('utf-8'), TOKEN.encode('utf-8')):
            return self._reply(401)
        try:
            json.loads(body)
        except ValueError:
            body = json.dumps({'text': body}, ensure_ascii=False)
        self._reply(200, {'sent_to': broadcast(body)})

    def _admin_reply(self, body):
        if not hmac.compare_digest(self._bearer().encode('utf-8'), TOKEN.encode('utf-8')):
            return self._reply(401, {'error': 'sai khoá admin'})
        try:
            j = json.loads(body); user = str(j.get('user', '')); text = clean_text(j.get('text', ''))[:REPLY_MAX]
            face = j.get('face', 'smile'); secs = int(j.get('time_display', 30))
        except (ValueError, AttributeError, TypeError):
            return self._reply(400, {'error': 'body phải là JSON {"user": "...", "text": "..."}'})
        if not text or user not in load_accounts():
            return self._reply(400, {'error': 'thiếu nội dung hoặc tài khoản không tồn tại'})
        if face not in FACES: face = 'smile'
        secs = max(3, min(600, secs))
        delivered = send_reply(user, text, face, secs)
        add_chat(user, text, 'out')
        print('[%s] admin -> %s: %s%s' % (now().strftime('%H:%M:%S'), user, text, '' if delivered else ' (chờ user online)'), flush=True)
        self._reply(200, {'ok': True, 'delivered': delivered})

    def _chat(self, body):
        user = session_user(self._bearer())
        if not user:
            return self._reply(401, {'error': 'chưa đăng nhập hoặc phiên hết hạn'})
        try:
            text = clean_text(json.loads(body).get('text', ''))
        except (ValueError, AttributeError):
            return self._reply(400, {'error': 'body phải là JSON {"text": "..."}'})
        if not text:
            return self._reply(400, {'error': 'tin nhắn trống'})
        with chat_lock:
            gap = time.time() - last_chat.get(user, 0)
            if gap < CHAT_MIN_GAP:
                return self._reply(429, {'error': 'gửi quá nhanh, đợi một chút'})
            last_chat[user] = time.time()
        m = add_chat(user, text)
        print('[%s] chat %s: %s' % (now().strftime('%H:%M:%S'), user, text[:60]), flush=True)
        self._reply(200, {'ok': True, 'id': m['id']})

    def _login(self, body):
        ip = self.client_address[0]
        wait = locked_until(ip)
        if wait:
            return self._reply(429, {'error': 'thử sai quá nhiều, đợi %d giây' % max(1, int(wait - time.time()))})
        try:
            o = json.loads(body); user, pw = str(o.get('user', '')), str(o.get('password', ''))
        except (ValueError, AttributeError):
            return self._reply(400, {'error': 'body phải là JSON {"user","password"}'})
        ok = check_password(user, pw)
        note_login(ip, ok)
        print('[%s] đăng nhập %s: %s (%s)' % (now().strftime('%H:%M:%S'), user[:40], 'OK' if ok else 'SAI', ip), flush=True)
        if not ok:
            return self._reply(401, {'error': 'sai tài khoản hoặc mật khẩu'})
        self._reply(200, {'token': new_session(user), 'user': user, 'expires_in': int(SESSION_HOURS * 3600)})

    def log_message(self, *a): pass

if __name__ == '__main__':
    if len(sys.argv) > 1:
        cli(sys.argv[1:]); sys.exit(0)
    if not load_accounts():
        print('! Chưa có tài khoản nào trong %s -> không ai đăng nhập được. Tạo bằng: python3 sse_server.py adduser <tên>' % ACCOUNTS_FILE, flush=True)
    load_chat()
    threading.Thread(target=scheduler, daemon=True).start()
    def refresh_users():                # tài khoản mới thêm vào accounts.txt cũng hiện bên admin
        while True:
            time.sleep(10)
            if admins: notify_admins({'type': 'users', 'users': user_list()})
    threading.Thread(target=refresh_users, daemon=True).start()
    print('SSE server http://0.0.0.0:%d  tz=%s  giờ server=%s  tài khoản=%d' % (PORT, TZ_NAME, now().strftime('%H:%M:%S'), len(load_accounts())), flush=True)
    ThreadingHTTPServer(('0.0.0.0', PORT), H).serve_forever()
