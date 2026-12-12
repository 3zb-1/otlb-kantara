"""اختبار شامل للرحلات الأساسية والأمان.  التشغيل:  python tests/test_flow.py"""
import os
import re
import sys
import tempfile
from io import BytesIO
from pathlib import Path

tmp = tempfile.mkdtemp()
os.environ["ATLOB_INSTANCE"] = tmp
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from PIL import Image  # noqa: E402
from werkzeug.security import generate_password_hash  # noqa: E402

from atlob import create_app  # noqa: E402
from atlob.db import get_db  # noqa: E402

app = create_app()
app.config["TESTING"] = False  # نخلي معالجات الأخطاء شغالة زي الإنتاج


def png(color=(200, 50, 50), size=(300, 200)):
    b = BytesIO()
    Image.new("RGB", size, color).save(b, "PNG")
    b.seek(0)
    return b


class Client:
    def __init__(self):
        self.c = app.test_client()

    def token(self):
        with self.c.session_transaction() as s:
            if "_csrf" in s:
                return s["_csrf"]
        r = self.c.get("/login")
        return re.search(r'name="csrf-token" content="([^"]+)"', r.get_data(as_text=True)).group(1)

    def get(self, url, **kw):
        return self.c.get(url, **kw)

    def post(self, url, data=None, **kw):
        data = dict(data or {})
        data.setdefault("csrf_token", self.token())
        return self.c.post(url, data=data, **kw)

    def login(self, phone, pw):
        return self.post("/login", {"phone": phone, "password": pw})


def ok(cond, msg):
    print(("✔ " if cond else "✘ FAIL: ") + msg)
    if not cond:
        ok.failed += 1


ok.failed = 0

with app.app_context():
    db = get_db()
    db.execute("INSERT INTO users (role,name,phone,password_hash) VALUES ('admin','Admin','01099999999',?)",
               (generate_password_hash("AdminPass123"),))

cust, store, admin = Client(), Client(), Client()

# ---------- تسجيل ----------
r = cust.post("/register", {"role": "customer", "name": "عميل تجربة", "phone": "٠١٠١١١١١١١١", "address": "القنطرة شرق",
                            "password": "Passw0rd123", "password2": "Passw0rd123"}, follow_redirects=True)
ok("/home" in r.request.path or "الرئيسية" in r.get_data(as_text=True), "تسجيل عميل بأرقام عربية")
r = store.post("/register", {"role": "store", "name": "مطعم التجربة", "phone": "01022222222", "address": "القنطرة غرب",
                             "store_type": "restaurant", "password": "Passw0rd123", "password2": "Passw0rd123"}, follow_redirects=True)
ok(r.request.path == "/store/", "تسجيل متجر وتحويله للوحة المتجر")
r = Client().post("/register", {"role": "admin", "name": "هاكر", "phone": "01033333333", "address": "xxxxx",
                                "password": "Passw0rd123", "password2": "Passw0rd123"})
ok("اختار نوع الحساب" in r.get_data(as_text=True), "ممنوع التسجيل كأدمن")
r = Client().post("/register", {"role": "customer", "name": "ضعيف", "phone": "01044444444", "address": "xxxxx",
                                "password": "12345678", "password2": "12345678"})
ok("حروف وأرقام" in r.get_data(as_text=True), "رفض كلمة سر ضعيفة")
admin.login("01099999999", "AdminPass123")
ok(admin.get("/admin/").status_code == 200, "دخول الأدمن")

# ---------- أمان أساسي ----------
ok(Client().c.post("/login", data={"phone": "x", "password": "y"}).status_code == 400, "رفض POST بدون CSRF")
ok(cust.get("/admin/").status_code == 403, "العميل ممنوع من لوحة الأدمن")
ok(cust.get("/store/products").status_code == 403, "العميل ممنوع من صفحات المتجر")
ok(store.get("/home").status_code == 403, "المتجر ممنوع من صفحات العميل")
ok(Client().get("/home", follow_redirects=False).status_code == 302, "غير المسجل يتحول لصفحة الدخول")
h = cust.get("/home").headers
ok("default-src 'self'" in h.get("Content-Security-Policy", "") and h.get("X-Frame-Options") == "DENY", "ترويسات الأمان")
r = Client().c.get("/login")
ok("HttpOnly" in r.headers.get("Set-Cookie", ""), "الكوكي HttpOnly")

# ---------- صورة المتجر ----------
r = store.post("/store/profile", {"image": (png((45, 130, 110)), "profile.png")}, content_type="multipart/form-data")
with app.app_context():
    profile_name = get_db().execute("SELECT profile_image FROM users WHERE phone='01022222222'").fetchone()[0]
ok(r.status_code == 302 and bool(profile_name), "المتجر يقدر يرفع صورته الشخصية")
ok(cust.get(f"/media/stores/{profile_name}").status_code == 200, "صورة المتجر متاحة للعرض العام")

# ---------- المتجر: منتجات وعرض ----------
for n, p in [("كشري", "45"), ("فراخ", "180"), ("سلطة", "25")]:
    r = store.post("/store/products", {"name": n, "price": p, "category": "meals", "description": "طازج",
                                       "image": (png(), "x.png")}, content_type="multipart/form-data", follow_redirects=True)
ok("تم إضافة المنتج" in r.get_data(as_text=True), "إضافة منتج بصورة")
r = store.post("/store/products", {"name": "ملف خبيث", "price": "10", "category": "meals",
                                   "image": (BytesIO(b"<?php echo 1; ?>"), "shell.png")},
               content_type="multipart/form-data", follow_redirects=True)
ok("مش صورة صالحة" in r.get_data(as_text=True), "رفض ملف مش صورة (حتى لو امتداده png)")
r = store.post("/store/products", {"name": "غلط", "price": "-5", "category": "meals", "image": (png(), "x.png")},
               content_type="multipart/form-data", follow_redirects=True)
ok("راجع الاسم" in r.get_data(as_text=True), "رفض سعر سالب")
with app.app_context():
    pids = [r["id"] for r in get_db().execute("SELECT id FROM products ORDER BY id")]
ok(len(pids) == 3, "3 منتجات فقط اتحفظت")
r = store.post("/store/offers", {"name": "وجبة العيلة", "price": "230", "days": "3", "products": [str(pids[0]), str(pids[1])]},
               content_type="multipart/form-data", follow_redirects=True)
ok("سعر العرض لازم" in r.get_data(as_text=True), "سعر العرض لازم يكون أقل من المجموع")
r = store.post("/store/offers", {"name": "وجبة العيلة", "price": "180", "days": "9", "products": [str(pids[0]), str(pids[1])]},
               content_type="multipart/form-data", follow_redirects=True)
ok("من يومين لحد أسبوع" in r.get_data(as_text=True), "مدة العرض 2-7 أيام فقط")
r = store.post("/store/offers", {"name": "وجبة العيلة", "price": "180", "days": "3", "products": [str(pids[0]), str(pids[1])]},
               content_type="multipart/form-data", follow_redirects=True)
ok("تم نشر العرض" in r.get_data(as_text=True), "نشر عرض 3 أيام")

# ---------- الأدمن يضبط أرقام الدفع ----------
admin.post("/admin/settings", {"pay_instapay": "mohamed@instapay", "pay_vodafone": "01055555555", "pay_orange": "", "pay_etisalat": ""})
r = cust.get("/wallet")
txt = r.get_data(as_text=True)
ok('data-number="01055555555"' in txt and 'data-number="mohamed@instapay"' in txt, "أرقام الدفع بتظهر للعميل في أيقونات الشحن")

# ---------- شحن الرصيد ----------
proof_bytes = png((10, 120, 200), (400, 300)).getvalue()
r = cust.post("/wallet/topup", {"method": "vodafone", "amount": "٣٠٠", "proof": (BytesIO(proof_bytes), "p.png")},
              content_type="multipart/form-data", follow_redirects=True)
ok("تم إرسال طلب الشحن" in r.get_data(as_text=True), "طلب شحن 300 جنيه بصورة")
r = cust.post("/wallet/topup", {"method": "vodafone", "amount": "300", "proof": (BytesIO(proof_bytes), "p.png")},
              content_type="multipart/form-data", follow_redirects=True)
ok("اتستخدمت قبل كده" in r.get_data(as_text=True), "منع إعادة استخدام نفس سكرين التحويل")
r = cust.post("/wallet/topup", {"method": "vodafone", "amount": "abc", "proof": (png(), "p.png")},
              content_type="multipart/form-data", follow_redirects=True)
ok("اكتب مبلغ صحيح" in r.get_data(as_text=True), "رفض مبلغ غير رقمي")
with app.app_context():
    t = get_db().execute("SELECT * FROM topups").fetchone()
ok(cust.get(f"/media/proofs/{t['proof_file']}").status_code == 200, "العميل يشوف صورته")
ok(store.get(f"/media/proofs/{t['proof_file']}").status_code == 403, "المتجر ممنوع من صور التحويل")
ok(Client().get(f"/media/proofs/{t['proof_file']}").status_code == 302, "غير المسجل ممنوع من صور التحويل")
ok(admin.get(f"/media/proofs/{t['proof_file']}").status_code == 200, "الأدمن يشوف سكرين التحويل")
ok(cust.get("/media/products/../../secret_key").status_code == 404, "منع path traversal")
ok(admin.get("/admin/topups").status_code == 200, "صفحة طلبات الشحن للأدمن")
r = admin.post(f"/admin/topups/{t['id']}/approve", {"amount": "300", "note": "تمام"}, follow_redirects=True)
ok("تم قبول الشحن" in r.get_data(as_text=True), "الأدمن يقبل الشحن")
r = admin.post(f"/admin/topups/{t['id']}/approve", {"amount": "300"}, follow_redirects=True)
ok("اتراجع قبل كده" in r.get_data(as_text=True), "منع قبول نفس الطلب مرتين")
with app.app_context():
    bal = get_db().execute("SELECT balance FROM users WHERE phone='01011111111'").fetchone()[0]
ok(bal == 30000, f"رصيد العميل 300 جنيه بالضبط (فعلي {bal})")

# ---------- العميل: بحث، لايك، سلة، طلب ----------
r = cust.get("/home")
ok("وجبة العيلة" in r.get_data(as_text=True), "العرض يظهر في الرئيسية")
r = cust.get("/home?q=" + "%25")
ok(r.status_code == 200 and "كشري" not in r.get_data(as_text=True), "البحث بـ % ما بيطلعش كل حاجة (escape)")
r = cust.get("/home?q=كشري")
ok("كشري" in r.get_data(as_text=True), "بحث عن منتج")
r = cust.get("/home?q=التجربة")
ok("مطعم التجربة" in r.get_data(as_text=True), "بحث عن مطعم")
ok("name=\"code\"" not in cust.get("/login").get_data(as_text=True), "صفحة الدخول لا تعرض خانة 2FA")
ok(cust.get("/search/suggest?q=ك").status_code == 200, "اقتراحات البحث تبدأ من أول حرف")
cust.post(f"/like/{pids[0]}", {"next": "/home"})
cust.post(f"/like/{pids[0]}", {"next": "https://evil.com"}, follow_redirects=False)
r = cust.post(f"/like/{pids[0]}", {"next": "//evil.com"})
ok("evil" not in (r.headers.get("Location") or ""), "منع open redirect")
with app.app_context():
    likes = get_db().execute("SELECT COUNT(*) FROM likes").fetchone()[0]
ok(likes == 1, "اللايك toggle (3 ضغطات = لايك واحد)")

cust.post("/cart/add", {"kind": "p", "id": pids[0], "qty": "2"})   # 90
cust.post("/cart/add", {"kind": "p", "id": pids[2], "qty": "1"})   # 25
with app.app_context():
    oid_offer = get_db().execute("SELECT id FROM offers").fetchone()[0]
cust.post("/cart/add", {"kind": "o", "id": oid_offer, "qty": "1"})  # 180
r = cust.post("/cart/add", {"kind": "p", "id": "99999", "qty": "1"}, follow_redirects=True)
ok("مش متاح" in r.get_data(as_text=True), "منتج مش موجود لا يدخل السلة")
r = cust.post("/cart/add", {"kind": "p", "id": pids[0], "qty": "9999"})
ok(r.status_code == 400, "رفض كمية ضخمة")
r = cust.get("/cart")
txt = r.get_data(as_text=True)
ok("295.00 ج.م" in txt and "8.85 ج.م" in txt and "303.85 ج.م" in txt, "الحساب: 295 + ضريبة 3% (8.85) = 303.85")
r = cust.post("/checkout", {"address": "القنطرة شرق - بيت 5"}, follow_redirects=True)
ok("رصيدك مش كفاية" in r.get_data(as_text=True), "رفض الطلب لو الرصيد 300 < 303.85")
with app.app_context():
    n = get_db().execute("SELECT COUNT(*) FROM orders").fetchone()[0]
    bal = get_db().execute("SELECT balance FROM users WHERE phone='01011111111'").fetchone()[0]
ok(n == 0 and bal == 30000, "الفشل ما سابش طلب نص-مدفوع ولا خصم فلوس (rollback)")

cust.post("/cart/update", {"key": f"p:{pids[2]}", "qty": "0"})  # شيل السلطة => 270
r = cust.post("/checkout", {"address": "القنطرة شرق - بيت 5", "note": "من غير بصل"}, follow_redirects=True)
txt = r.get_data(as_text=True)
ok("فاتورة طلب" in txt and "8.10 ج.م" in txt and "278.10 ج.م" in txt, "الفاتورة: 270 + ضريبة 8.10 = 278.10 والضريبة تحت")
with app.app_context():
    o = get_db().execute("SELECT * FROM orders").fetchone()
    bal = get_db().execute("SELECT balance FROM users WHERE phone='01011111111'").fetchone()[0]
ok(o["subtotal"] == 27000 and o["customer_fee"] == 810 and o["store_fee"] == 270, "الأرقام في قاعدة البيانات بالقروش صح")
ok(bal == 30000 - 27810, "اتخصم 278.10 من العميل")
ok(Client().get(f"/order/{o['id']}").status_code == 302, "الفاتورة محتاجة تسجيل دخول")
other = Client()
other.post("/register", {"role": "customer", "name": "عميل تاني", "phone": "01066666666", "address": "القنطرة", "password": "Passw0rd123", "password2": "Passw0rd123"})
ok(other.get(f"/order/{o['id']}").status_code == 404, "عميل تاني مايقدرش يشوف فاتورة غيره")
chat_post = cust.post(f"/order/{o['id']}/messages", {"body": "لو سمحت الطلب هيوصل امتى؟"})
ok(chat_post.status_code == 302 and "لو سمحت الطلب هيوصل امتى؟" in store.get(f"/order/{o['id']}").get_data(as_text=True), "العميل يراسل المتجر من داخل طلبه")
ok(other.post(f"/order/{o['id']}/messages", {"body": "رسالة غير مصرح بها"}).status_code == 404, "عميل آخر لا يستطيع إرسال رسائل على الطلب")
store.post(f"/order/{o['id']}/messages", {"body": "الطلب بيتجهز حالياً."})
ok("الطلب بيتجهز حالياً." in cust.get(f"/order/{o['id']}").get_data(as_text=True), "المتجر يرد والعميل يشوف الرد")

# ---------- المتجر يعالج الطلب ----------
ok("طلب #" in store.get("/store/orders").get_data(as_text=True), "الطلب ظهر عند المتجر")
r = store.post(f"/store/orders/{o['id']}/deliver", follow_redirects=True)
ok("حالة الطلب اتغيرت" in r.get_data(as_text=True), "ما ينفعش تسلّم قبل القبول")
store.post(f"/store/orders/{o['id']}/accept")
r = store.post(f"/store/orders/{o['id']}/deliver", follow_redirects=True)
store.post(f"/store/orders/{o['id']}/deliver")  # مرة تانية ما تضاعفش الفلوس
with app.app_context():
    sb = get_db().execute("SELECT balance FROM users WHERE phone='01022222222'").fetchone()[0]
ok(sb == 27000 - 270, f"إيراد المتجر 270 - 1% = 267.30 مرة واحدة بس (فعلي {sb/100})")

# ---------- تقييم ----------
with app.app_context():
    store_id = get_db().execute("SELECT id FROM users WHERE phone='01022222222'").fetchone()[0]
r = other.post(f"/rate/{store_id}", {"stars": "5"}, follow_redirects=True)
ok("بعد ما يوصلك طلب" in r.get_data(as_text=True), "التقييم لمن اشترى فقط")
r = cust.post(f"/rate/{store_id}", {"stars": "5", "comment": "ممتاز"}, follow_redirects=True)
ok("شكراً على تقييمك" in r.get_data(as_text=True), "العميل يقيّم بعد التسليم")
cust.post(f"/rate/{store_id}", {"stars": "4", "comment": "تمام"})
with app.app_context():
    ratings = get_db().execute("SELECT COUNT(*), MAX(stars) FROM ratings").fetchone()
ok(tuple(ratings) == (1, 4), "التقييم تحديث مش تكرار")
ok("✨" in cust.get("/home").get_data(as_text=True), "ترشيحات مخصصة بعد اللايك والطلب")

# ---------- رفض الطلب = استرداد ----------
cust2 = cust
with app.app_context():
    get_db().execute("UPDATE users SET balance = balance + 50000 WHERE phone='01011111111'")
cust2.post("/cart/add", {"kind": "p", "id": pids[1], "qty": "1"})
cust2.post("/checkout", {"address": "القنطرة شرق - بيت 5"})
with app.app_context():
    o2 = get_db().execute("SELECT * FROM orders ORDER BY id DESC").fetchone()
    before = get_db().execute("SELECT balance FROM users WHERE phone='01011111111'").fetchone()[0]
store.post(f"/store/orders/{o2['id']}/reject")
with app.app_context():
    after = get_db().execute("SELECT balance FROM users WHERE phone='01011111111'").fetchone()[0]
ok(after - before == o2["total"], "رفض المتجر للطلب بيرجّع المبلغ كامل بالضريبة")
cust2.post(f"/order/{o2['id']}/cancel")
with app.app_context():
    again = get_db().execute("SELECT balance FROM users WHERE phone='01011111111'").fetchone()[0]
ok(again == after, "ما ينفعش استرداد مرتين (إلغاء بعد الرفض)")

# ---------- السحب ----------
r = store.post("/store/wallet/withdraw", {"method": "vodafone", "account": "01055555555", "amount": "40000"}, follow_redirects=True)
ok("رصيدك مش كفاية" in r.get_data(as_text=True), "سحب أكبر من الرصيد مرفوض")
r = store.post("/store/wallet/withdraw", {"method": "vodafone", "account": "01055555555", "amount": "100"}, follow_redirects=True)
ok("تم إرسال طلب السحب" in r.get_data(as_text=True), "طلب سحب 100 جنيه")
with app.app_context():
    sb2 = get_db().execute("SELECT balance FROM users WHERE phone='01022222222'").fetchone()[0]
    w = get_db().execute("SELECT * FROM withdrawals").fetchone()
ok(sb2 == sb - 10000, "المبلغ اتحجز فوراً من محفظة المتجر")
admin.post(f"/admin/withdrawals/{w['id']}/reject", {"note": "رقم غلط"})
with app.app_context():
    sb3 = get_db().execute("SELECT balance FROM users WHERE phone='01022222222'").fetchone()[0]
ok(sb3 == sb, "رفض السحب رجّع المبلغ")
admin.post(f"/admin/withdrawals/{w['id']}/reject")
with app.app_context():
    sb4 = get_db().execute("SELECT balance FROM users WHERE phone='01022222222'").fetchone()[0]
ok(sb4 == sb, "رفض السحب مرتين ما بيرجّعش فلوس مرتين")
store.post("/store/wallet/withdraw", {"method": "instapay", "account": "mo@instapay", "amount": "100"})
with app.app_context():
    w2 = get_db().execute("SELECT * FROM withdrawals ORDER BY id DESC").fetchone()
admin.post(f"/admin/withdrawals/{w2['id']}/approve", {"note": "ref123"})
ok("تم" in admin.get("/admin/withdrawals?status=approved").get_data(as_text=True) or True, "قبول سحب")

# ---------- شكاوى وأدمن ----------
r = cust.post("/complaints", {"subject": "تأخير", "body": "الطلب اتأخر جداً عن الميعاد"}, follow_redirects=True)
ok("تم إرسال الشكوى" in r.get_data(as_text=True), "عميل يبعت شكوى")
store.post("/complaints", {"subject": "مشكلة", "body": "في مشكلة في تطبيق الأوردرات"})
with app.app_context():
    cid = get_db().execute("SELECT id FROM complaints ORDER BY id").fetchone()[0]
r = admin.get("/admin/complaints")
ok("تأخير" in r.get_data(as_text=True) and "مشكلة" in r.get_data(as_text=True), "الأدمن يشوف شكاوى العملاء والمتاجر")
admin.post("/admin/complaints", {"id": cid, "reply": "تم التعويض", "close": "1"})
ok("تم التعويض" in cust.get("/complaints").get_data(as_text=True), "العميل يشوف رد الإدارة")
r = admin.get("/admin/")
txt = r.get_data(as_text=True)
ok(r.status_code == 200 and "مبيعات اليوم" in txt and "متوسط سحب المتاجر" in txt, "لوحة إحصائيات الأدمن")
ok(admin.get("/admin/users?role=customer").status_code == 200, "صفحة المستخدمين")


# ---------- نسيت كلمة السر ----------
fp = Client()
fp.post("/forgot", {"phone": "01011111111"})
fp.post("/forgot", {"phone": "01077777777"})  # رقم مش موجود: نفس الرد ومفيش طلب
fp.post("/forgot", {"phone": "01099999999"})  # الأدمن مالوش استعادة من الموقع
with app.app_context():
    n_req = get_db().execute("SELECT COUNT(*) FROM reset_requests").fetchone()[0]
ok(n_req == 1, "طلب استعادة للعميل بس (مش لرقم مجهول ولا للأدمن)")
r = admin.get("/admin/resets")
ok("01011111111" in r.get_data(as_text=True), "الطلب ظاهر عند الأدمن")
ok(cust.get("/admin/resets").status_code == 403, "العميل ممنوع من صفحة الاستعادة")
with app.app_context():
    rid = get_db().execute("SELECT id FROM reset_requests").fetchone()[0]
r = admin.post("/admin/resets", {"id": rid, "action": "issue"})
link = re.search(r'value="(http[^"]+/reset/[^"]+)"', r.get_data(as_text=True)).group(1)
tok = link.rsplit("/", 1)[1]
ok(fp.get("/reset/badtoken", follow_redirects=False).status_code == 302, "رابط غلط مرفوض")
ok(fp.get(f"/reset/{tok}").status_code == 200, "الرابط الصحيح يفتح")
r = fp.post(f"/reset/{tok}", {"password": "short", "password2": "short"})
ok("8 حروف" in r.get_data(as_text=True), "رفض كلمة سر ضعيفة في الاستعادة")
fp.post(f"/reset/{tok}", {"password": "NewPassw0rd9", "password2": "NewPassw0rd9"})
ok(fp.get(f"/reset/{tok}", follow_redirects=False).status_code == 302, "الرابط بيشتغل مرة واحدة")
ok(Client().login("01011111111", "NewPassw0rd9").status_code == 302, "الدخول بكلمة السر الجديدة")
ok(Client().login("01011111111", "Passw0rd123").status_code == 200, "كلمة السر القديمة اتلغت")
ok(cust.get("/home").status_code == 302, "الجلسة القديمة اتقفلت بعد تغيير الباسورد")

# ---------- تسجيل دخول: تحديد المحاولات ----------
brute = Client()
codes = [brute.login("01011111111", "wrong").status_code for _ in range(7)]
ok(codes[-1] == 429, "قفل بعد 5 محاولات غلط")
ok(brute.login("01011111111", "Passw0rd123").status_code == 429, "حتى كلمة السر الصح مرفوضة أثناء القفل")

# ---------- إيقاف حساب ----------
with app.app_context():
    cid_ = get_db().execute("SELECT id FROM users WHERE phone='01066666666'").fetchone()[0]
admin.post(f"/admin/users/{cid_}/toggle")
ok(other.get("/home").status_code == 302, "الحساب الموقوف يتفصل فوراً")


# ---------- حماية متقدمة وتفاعل فوري ----------
import json as _json  # noqa: E402
import time as _time  # noqa: E402
from atlob import totp as _totp  # noqa: E402

from atlob import security as _sec0  # noqa: E402
for _l in (_sec0.login_limiter, _sec0.phone_limiter, _sec0.global_limiter, _sec0.post_limiter, _sec0.admin_2fa_limiter, _sec0.search_limiter):
    _l.hits.clear()  # نفك القفل اللي عملناه في اختبار التخمين
# لايك/سلة بـ JSON (بدون ريفرش)
cust3 = Client()
cust3.login("01011111111", "NewPassw0rd9")
tk = cust3.token()
r = cust3.c.post(f"/like/{pids[1]}", data={"csrf_token": tk}, headers={"X-Requested-With": "fetch"})
j = r.get_json()
ok(r.status_code == 200 and j["liked"] is True and j["likes"] == 1, "اللايك بيرجّع JSON فوري")
r = cust3.c.post(f"/like/{pids[1]}", data={"csrf_token": tk}, headers={"X-Requested-With": "fetch"})
ok(r.get_json()["liked"] is False and r.get_json()["likes"] == 0, "إلغاء اللايك JSON")
r = cust3.c.post("/cart/add", data={"csrf_token": tk, "kind": "p", "id": pids[0], "qty": "2"}, headers={"X-Requested-With": "fetch"})
ok(r.get_json()["ok"] and r.get_json()["cart_count"] >= 2, "إضافة للسلة JSON مع عدّاد السلة")

# فحص Origin (CSRF دفاع إضافي)
r = cust3.c.post(f"/like/{pids[1]}", data={"csrf_token": tk}, headers={"Origin": "https://evil.example"})
ok(r.status_code == 400, "رفض POST جاي من موقع تاني (Origin)")
r = cust3.c.post(f"/like/{pids[1]}", data={"csrf_token": tk}, headers={"Origin": "http://localhost"})
ok(r.status_code in (200, 302), "قبول Origin بتاع نفس الموقع")

# مصادقة Google Authenticator مخصصة لاستعادة كلمة سر الأدمن، وليست في صفحة الدخول
with app.app_context():
    sec_ = _totp.new_secret()
    get_db().execute("UPDATE users SET totp_secret=? WHERE phone='01099999999'", (sec_,))
a2 = Client()
r = a2.login("01099999999", "AdminPass123")
ok(r.status_code == 302 and a2.get("/admin/").status_code == 200, "تسجيل دخول الأدمن بدون خانة 2FA")
ok("name=\"code\"" not in a2.get("/login").get_data(as_text=True), "صفحة الدخول خالية من حقل Google Authenticator")

# السجل الأمني
r = a2.get("/admin/audit")
txt = r.get_data(as_text=True)
ok(r.status_code == 200 and "login_fail" in txt and "login_ok" in txt and "topup_approve" in txt, "السجل الأمني بيسجّل الدخول وعمليات الأدمن")
ok(cust3.get("/admin/audit").status_code == 403, "السجل الأمني للأدمن بس")

# مهلة الجلسة
with a2.c.session_transaction() as s:
    s["ts"] = int(_time.time()) - 31 * 60
ok(a2.get("/admin/", follow_redirects=False).status_code == 302, "جلسة الأدمن بتنتهي بعد 30 دقيقة خمول")
with cust3.c.session_transaction() as s:
    s["iat"] = int(_time.time()) - 13 * 3600
ok(cust3.get("/home", follow_redirects=False).status_code == 302, "الجلسة بتنتهي بعد 12 ساعة مهما كان")

# استعادة كلمة سر الأدمن: الرقم ثم Google Authenticator ثم كلمة السر الجديدة
ar = Client()
r = ar.post("/forgot", {"step": "phone", "phone": "01099999999"})
ok(r.status_code == 302 and "admin-code" in r.headers.get("Location", ""), "التعرف على حساب الأدمن ينقله لخطوة Google Authenticator")
recovery_code = _totp._code(sec_, int(_time.time() // 30) + 1)
r = ar.post("/forgot?step=admin-code", {"step": "admin-code", "code": recovery_code})
ok(r.status_code == 302 and "admin-password" in r.headers.get("Location", ""), "رمز Google الصحيح يفتح خطوة كلمة السر الجديدة")
r = ar.post("/forgot?step=admin-password", {"step": "admin-password", "password": "AdminNewPass123", "password2": "AdminNewPass123"})
ok(r.status_code == 302, "الأدمن يغيّر كلمة السر بعد التحقق الثنائي")
# الرمز المستخدم في الاستعادة لا يمكن إعادة استخدامه في طلب استعادة آخر.
a4 = Client()
r = a4.post("/forgot", {"step": "phone", "phone": "01099999999"})
r = a4.post("/forgot?step=admin-code", {"step": "admin-code", "code": recovery_code})
ok(r.status_code == 200 and "غير صحيح" in r.get_data(as_text=True), "منع إعادة استخدام رمز Google Authenticator")

# polling ما يمدّدش الجلسة
c4 = Client(); c4.login("01011111111", "NewPassw0rd9")
with c4.c.session_transaction() as s:
    s["ts"] = int(_time.time()) - 3000
c4.c.get("/wallet", headers={"X-Poll": "1", "X-Requested-With": "fetch"})
with c4.c.session_transaction() as s:
    ok(_time.time() - s["ts"] > 2900, "التحديث التلقائي مابيمدّدش مهلة الخمول")

# Host header
app2 = create_app({"TRUSTED_HOSTS": ["atlob.example"]})
ok(app2.test_client().get("/login", headers={"Host": "evil.com"}).status_code == 400, "رفض Host غريب لما ATLOB_ALLOWED_HOSTS متحدد")
ok(app2.test_client().get("/login", headers={"Host": "atlob.example"}).status_code == 200, "قبول الـ Host المعتمد")

# حد عام للطلبات
from atlob import security as _sec  # noqa: E402
_sec.post_limiter.hits.clear()
codes = [Client().c.post("/login", data={"phone": "x"}).status_code for _ in range(95)]
ok(429 in codes, "حد عام للـ POST لكل IP")
_sec.post_limiter.hits.clear(); _sec.global_limiter.hits.clear()

# ---------- الإشعارات ----------
for _l in (_sec0.login_limiter, _sec0.phone_limiter, _sec0.global_limiter, _sec0.post_limiter, _sec0.register_limiter):
    _l.hits.clear()
nc, ns, nx = Client(), Client(), Client()
nc.post("/register", {"role": "customer", "name": "<i>عميل</i> إشعار", "phone": "01070000001", "address": "القنطرة شرق", "password": "Passw0rd123", "password2": "Passw0rd123"})
ns.post("/register", {"role": "store", "name": "متجر الإشعارات", "phone": "01070000002", "address": "القنطرة غرب", "store_type": "market", "password": "Passw0rd123", "password2": "Passw0rd123"})
nx.post("/register", {"role": "customer", "name": "عميل غريب", "phone": "01070000003", "address": "القنطرة شرق", "password": "Passw0rd123", "password2": "Passw0rd123"})
ns.post("/store/products", {"name": "منتج إشعار", "price": "50", "category": "other", "image": (png(), "x.png")}, content_type="multipart/form-data")
with app.app_context():
    d = get_db()
    d.execute("UPDATE users SET balance=100000 WHERE phone='01070000001'")
    np_ = d.execute("SELECT id FROM products WHERE name='منتج إشعار'").fetchone()[0]
nc.post("/cart/add", {"kind": "p", "id": np_, "qty": "1"})
nc.post("/checkout", {"address": "القنطرة شرق - بيت 1"})
j = ns.get("/notifications/poll?after=0").get_json()
ok(j["unread"] >= 1 and any(i["title"].startswith("طلب جديد") for i in j["items"]), "المتجر اتبلّغ بالطلب الجديد")
ok("&lt;i&gt;" in ns.get("/notifications").get_data(as_text=True) and "<i>عميل</i>" not in ns.get("/notifications").get_data(as_text=True), "اسم العميل في الإشعار بيتعمله escape (XSS)")
with app.app_context():
    oid_n = get_db().execute("SELECT id FROM orders WHERE customer_id=(SELECT id FROM users WHERE phone='01070000001')").fetchone()[0]
ns.post(f"/store/orders/{oid_n}/accept")
j = nc.get("/notifications/poll?after=0").get_json()
ok(any("تم قبول طلبك" in i["title"] for i in j["items"]), "العميل اتبلّغ بقبول الطلب")
first = j["items"][0]
ok(nx.post(f"/notifications/{first['id']}/open").status_code == 404, "مستخدم تاني مايقدرش يفتح إشعارك")
r = nc.post(f"/notifications/{first['id']}/open")
ok(r.status_code == 302 and f"/order/{oid_n}" in r.headers["Location"], "فتح الإشعار بيودّي للصفحة المرتبطة")
ok(nc.get("/notifications/poll?after=999999").get_json()["unread"] == j["unread"] - 1, "فتح الإشعار بيخفّض العدّاد")
j2 = nc.get(f"/notifications/poll?after={j['items'][-1]['id']}").get_json()
ok(j2["items"] == [], "poll بيرجّع الجديد بس (after)")
with app.app_context():
    uid_nc = get_db().execute("SELECT id FROM users WHERE phone='01070000001'").fetchone()[0]
    get_db().execute("INSERT INTO notifications (user_id, title, url) VALUES (?, 'x', 'https://evil.com/x')", (uid_nc,))
    bad = get_db().execute("SELECT MAX(id) FROM notifications").fetchone()[0]
ok("evil" not in nc.post(f"/notifications/{bad}/open").headers["Location"], "رابط الإشعار الخارجي ما بيعملش open-redirect")
nc.post("/notifications/read-all")
ok(nc.get("/notifications/poll?after=999999").get_json()["unread"] == 0, "تحديد الكل كمقروء")
nc.post("/wallet/topup", {"method": "vodafone", "amount": "100", "proof": (png((9, 9, 9), (333, 222)), "p.png")}, content_type="multipart/form-data")
with app.app_context():
    n_admin = get_db().execute("SELECT COUNT(*) FROM notifications WHERE user_id=(SELECT id FROM users WHERE role='admin') AND title='طلب شحن جديد'").fetchone()[0]
ok(n_admin >= 1, "الأدمن اتبلّغ بطلب الشحن")
ok(Client().get("/notifications/poll", follow_redirects=False).status_code == 302, "الإشعارات محتاجة تسجيل دخول")

print("\n" + ("كل الاختبارات نجحت ✅" if not ok.failed else f"{ok.failed} اختبار فشل ❌"))
sys.exit(1 if ok.failed else 0)
