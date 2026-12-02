#!/usr/bin/env python3
"""Server SSE cho đồng hồ cát (chỉ dùng thư viện chuẩn).

Chạy:   TOKEN=abc123 python3 sse_server_demo.py          (cổng 8787, múi giờ Asia/Ho_Chi_Minh)
        biến môi trường: TOKEN, PORT, TZ_NAME

Client: GET  /events    header  Authorization: Bearer <TOKEN>    -> luồng SSE
        Mỗi sự kiện:    data: {"text": "...", "face": "happy", "time_display": 300}
        - text          nội dung bong bóng (tối đa 70 ký tự)
        - face          happy | cheer | open | heart | relax | star | smile   (mặc định open)
        - time_display  số GIÂY hiện tin (mặc định 30)

Lịch mặc định (SCHEDULE bên dưới): đúng giờ server tự gửi sự kiện cho mọi client đang nối.
Client nối vào giữa khung giờ sẽ nhận ngay tin đang hiện, với time_display = số giây còn lại.

Push tay: POST /push  (cùng header)  body JSON  {"text": "...", "face": "heart", "time_display": 20}
"""
import json, os, queue, threading, time
from datetime import datetime, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

try:
    from zoneinfo import ZoneInfo
except ImportError:
    ZoneInfo = None

TOKEN = os.environ.get('TOKEN', 'abc123')
PORT = int(os.environ.get('PORT', '8787'))
TZ_NAME = os.environ.get('TZ_NAME', 'Asia/Ho_Chi_Minh')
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
    def _auth(self):
        ok = self.headers.get('Authorization') == 'Bearer ' + TOKEN
        if not ok:
            self.send_response(401); self.end_headers()
        return ok

    def do_GET(self):
        if self.path != '/events':
            self.send_response(404); self.end_headers(); return
        if not self._auth(): return
        self.send_response(200)
        self.send_header('Content-Type', 'text/event-stream')
        self.send_header('Cache-Control', 'no-cache')
        self.send_header('Connection', 'keep-alive')
        self.end_headers()
        q = queue.Queue()
        with lock: clients.append(q)
        try:
            self.wfile.write(b': hello\n\n')
            cur = active_event()
            if cur: self.wfile.write(('data: %s\n\n' % cur).encode('utf-8'))   # nối giữa khung giờ -> thấy ngay
            self.wfile.flush()
            while True:
                try: msg = q.get(timeout=15)
                except queue.Empty: msg = ': ping\n\n'        # giữ kết nối sống
                self.wfile.write(msg.encode('utf-8')); self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError):
            pass
        finally:
            with lock: clients.remove(q)

    def do_POST(self):
        if self.path != '/push':
            self.send_response(404); self.end_headers(); return
        if not self._auth(): return
        body = self.rfile.read(int(self.headers.get('Content-Length', 0))).decode('utf-8')
        try:
            json.loads(body)
        except ValueError:
            body = json.dumps({'text': body}, ensure_ascii=False)
        k = broadcast(body)
        self.send_response(200); self.end_headers(); self.wfile.write(('sent to %d\n' % k).encode())

    def log_message(self, *a): pass

if __name__ == '__main__':
    threading.Thread(target=scheduler, daemon=True).start()
    print('SSE server http://0.0.0.0:%d  token=%s  tz=%s  giờ server=%s' % (PORT, TOKEN, TZ_NAME, now().strftime('%H:%M:%S')), flush=True)
    ThreadingHTTPServer(('0.0.0.0', PORT), H).serve_forever()
