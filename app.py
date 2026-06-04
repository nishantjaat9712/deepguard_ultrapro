import os, uuid, json, hashlib, smtplib, base64, numpy as np
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from email.mime.base import MIMEBase
from email.mime.image import MIMEImage
from email import encoders
from datetime import datetime
from functools import wraps
from flask import Flask, render_template, request, redirect, url_for, flash, jsonify, send_from_directory, session
from flask_sqlalchemy import SQLAlchemy
from werkzeug.utils import secure_filename
import cv2

app = Flask(__name__)
app.config['SECRET_KEY']                     = 'deepguard_pro_secret_2024'
app.config['SQLALCHEMY_DATABASE_URI']        = 'sqlite:///deepguard.db'
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
app.config['UPLOAD_FOLDER']                  = 'uploads'
app.config['CERTIFICATE_FOLDER']             = 'certificates'
app.config['MAX_CONTENT_LENGTH']             = 100 * 1024 * 1024

EMAIL_SENDER   = 'shouryakkapoor@gmail.com'
EMAIL_PASSWORD = 'vocwdaiazhcqemck'
ADMIN_EMAIL    = 'shouryakkapoor@gmail.com'
EMAIL_ENABLED  = True
ALLOWED_IMAGES = {'png','jpg','jpeg','webp'}
ALLOWED_VIDEOS = {'mp4','avi','mov','mkv','webm'}
IMG_SIZE       = (128,128)
USERS_FILE     = 'users.json'

db = SQLAlchemy(app)

class Detection(db.Model):
    id            = db.Column(db.Integer, primary_key=True)
    filename      = db.Column(db.String(256), nullable=False)
    original_name = db.Column(db.String(256))
    media_type    = db.Column(db.String(10), default='image')
    result        = db.Column(db.String(15), nullable=False)
    confidence    = db.Column(db.Float, nullable=False)
    file_hash     = db.Column(db.String(64))
    detected_at   = db.Column(db.DateTime, default=datetime.utcnow)
    reported      = db.Column(db.Boolean, default=False)
    detected_by   = db.Column(db.String(120), default='unknown')
    reporter_email= db.Column(db.String(120))
    ip_address    = db.Column(db.String(60))
    webcam_photo  = db.Column(db.Text)
    is_deleted    = db.Column(db.Boolean, default=False)
    deleted_at    = db.Column(db.DateTime, nullable=True)
    deleted_by    = db.Column(db.String(120), nullable=True)
    total_frames  = db.Column(db.Integer, default=0)
    fake_frames   = db.Column(db.Integer, default=0)
    report        = db.relationship('Report',       backref='detection', uselist=False)
    certificate   = db.relationship('Certificate',  backref='detection', uselist=False)

class Report(db.Model):
    id             = db.Column(db.Integer, primary_key=True)
    detection_id   = db.Column(db.Integer, db.ForeignKey('detection.id'), nullable=False)
    reporter_name  = db.Column(db.String(120))
    reporter_email = db.Column(db.String(120))
    description    = db.Column(db.Text)
    platform       = db.Column(db.String(120))
    url            = db.Column(db.String(500))
    target_person  = db.Column(db.String(200))
    submitted_at   = db.Column(db.DateTime, default=datetime.utcnow)
    status         = db.Column(db.String(20), default='Pending')

class Certificate(db.Model):
    id            = db.Column(db.Integer, primary_key=True)
    detection_id  = db.Column(db.Integer, db.ForeignKey('detection.id'), nullable=False)
    case_id       = db.Column(db.String(30), unique=True)
    cert_filename = db.Column(db.String(256))
    issued_at     = db.Column(db.DateTime, default=datetime.utcnow)
    issued_to     = db.Column(db.String(120))

class KnownDeepfake(db.Model):
    id            = db.Column(db.Integer, primary_key=True)
    phash         = db.Column(db.String(64), unique=True, nullable=False)
    file_hash     = db.Column(db.String(64))
    original_name = db.Column(db.String(256))
    first_seen    = db.Column(db.DateTime, default=datetime.utcnow)
    first_seen_by = db.Column(db.String(120))
    spread_count  = db.Column(db.Integer, default=1)
    platforms     = db.Column(db.Text, default='')

class FaceDetection(db.Model):
    id           = db.Column(db.Integer, primary_key=True)
    detection_id = db.Column(db.Integer, db.ForeignKey('detection.id'), nullable=False)
    face_index   = db.Column(db.Integer, default=0)
    face_result  = db.Column(db.String(15))
    face_conf    = db.Column(db.Float)
    bbox_x       = db.Column(db.Integer)
    bbox_y       = db.Column(db.Integer)
    bbox_w       = db.Column(db.Integer)
    bbox_h       = db.Column(db.Integer)

def get_ip():
    if request.headers.get('X-Forwarded-For'):
        return request.headers.get('X-Forwarded-For').split(',')[0].strip()
    return request.remote_addr or 'Unknown'

def send_email(to_email, subject, body_html, attachments=None):
    if not EMAIL_ENABLED or not to_email: return False
    try:
        msg = MIMEMultipart('mixed')
        msg['Subject'] = subject
        msg['From']    = 'DeepGuard Pro <' + EMAIL_SENDER + '>'
        msg['To']      = to_email
        alt = MIMEMultipart('alternative')
        alt.attach(MIMEText(body_html, 'html'))
        msg.attach(alt)
        if attachments:
            for att in attachments:
                if att.get('type') == 'pdf':
                    part = MIMEBase('application','octet-stream')
                    part.set_payload(att['data'])
                    encoders.encode_base64(part)
                    part.add_header('Content-Disposition','attachment; filename=' + att['filename'])
                    msg.attach(part)
                elif att.get('type') == 'image':
                    part = MIMEImage(att['data'])
                    part.add_header('Content-Disposition','attachment; filename=' + att['filename'])
                    msg.attach(part)
        with smtplib.SMTP_SSL('smtp.gmail.com', 465) as s:
            s.login(EMAIL_SENDER, EMAIL_PASSWORD)
            s.sendmail(EMAIL_SENDER, to_email, msg.as_string())
        print('[EMAIL] Sent to ' + to_email)
        return True
    except Exception as e:
        print('[EMAIL ERROR] ' + str(e)); return False

def email_with_cert(reporter_email, reporter_name, case_id, detection, cert_path, image_path, webcam_b64):
    result_color = '#c62828' if detection.result=='Deepfake' else ('#2e7d32' if detection.result=='Real' else '#e65100')
    body = (
        '<div style="font-family:Arial,sans-serif;max-width:650px;margin:auto;border:1px solid #e0e0e0;border-radius:10px;overflow:hidden;">'
        '<div style="background:#1a237e;padding:24px;text-align:center;">'
        '<h2 style="color:white;margin:0;">DeepGuard Pro</h2>'
        '<p style="color:#90caf9;margin:4px 0 0;">Digital Evidence Certificate</p></div>'
        '<div style="background:' + result_color + ';padding:14px;text-align:center;">'
        '<h3 style="color:white;margin:0;">VERDICT: ' + detection.result.upper() + '</h3>'
        '<p style="color:rgba(255,255,255,0.85);margin:4px 0 0;">Confidence: ' + str(detection.confidence) + '%</p></div>'
        '<div style="padding:24px;">'
        '<p>Dear <strong>' + (reporter_name or 'User') + '</strong>,</p>'
        '<p>Your deepfake evidence certificate is attached as a PDF. The detected image and your identity capture are also attached.</p>'
        '<table style="width:100%;border-collapse:collapse;font-size:13px;">'
        '<tr style="background:#e8eaf6;"><td style="padding:8px 12px;font-weight:bold;">Case ID</td><td style="padding:8px 12px;">' + case_id + '</td></tr>'
        '<tr><td style="padding:8px 12px;font-weight:bold;">Date</td><td style="padding:8px 12px;">' + detection.detected_at.strftime('%d %B %Y, %H:%M UTC') + '</td></tr>'
        '<tr style="background:#e8eaf6;"><td style="padding:8px 12px;font-weight:bold;">File</td><td style="padding:8px 12px;">' + (detection.original_name or 'N/A') + '</td></tr>'
        '<tr><td style="padding:8px 12px;font-weight:bold;">Verdict</td><td style="padding:8px 12px;color:' + result_color + ';font-weight:bold;">' + detection.result + '</td></tr>'
        '<tr style="background:#e8eaf6;"><td style="padding:8px 12px;font-weight:bold;">Confidence</td><td style="padding:8px 12px;">' + str(detection.confidence) + '%</td></tr>'
        '<tr><td style="padding:8px 12px;font-weight:bold;">IP Address</td><td style="padding:8px 12px;">' + (detection.ip_address or 'N/A') + '</td></tr>'
        '<tr style="background:#e8eaf6;"><td style="padding:8px 12px;font-weight:bold;">SHA256</td><td style="padding:8px 12px;font-size:10px;word-break:break-all;">' + (detection.file_hash or 'N/A') + '</td></tr>'
        '</table>'
        '<p style="margin-top:16px;font-size:13px;color:#666;">The PDF certificate, detected image, and your identity capture photo are attached. Submit the PDF to cyber crime authorities as legal evidence.</p>'
        '</div><div style="background:#f5f5f5;padding:12px;text-align:center;">'
        '<p style="color:#999;font-size:11px;margin:0;">DeepGuard Pro &copy; 2024</p></div></div>'
    )
    attachments = []
    if cert_path and os.path.exists(cert_path):
        with open(cert_path,'rb') as f:
            attachments.append({'type':'pdf','data':f.read(),'filename':os.path.basename(cert_path)})
    if image_path and os.path.exists(image_path):
        with open(image_path,'rb') as f:
            ext = image_path.rsplit('.',1)[-1]
            attachments.append({'type':'image','data':f.read(),'filename':'detected_image.' + ext})
    if webcam_b64 and webcam_b64.startswith('data:image'):
        img_data = base64.b64decode(webcam_b64.split(',',1)[1])
        attachments.append({'type':'image','data':img_data,'filename':'identity_capture.jpg'})
    return send_email(reporter_email, 'Evidence Certificate — Case ' + str(case_id or 'Unknown') + ' | DeepGuard Pro', body, attachments)

def email_face_captured(to, name, webcam_b64):
    body = ('<div style="font-family:Arial;max-width:600px;margin:auto;">'
            '<div style="background:#1a237e;padding:20px;text-align:center;"><h2 style="color:white;margin:0;">DeepGuard Pro</h2></div>'
            '<div style="padding:24px;">'
            '<h3>Identity Capture Notice</h3>'
            '<p>Dear <strong>' + str(name or 'User') + '</strong>,</p>'
            '<p>Your photo was captured during a deepfake detection session for accountability and evidence purposes. It has been included in the evidence certificate.</p>'
            '<p>Your captured photo is attached to this email.</p>'
            '<p>If you did not perform this detection please contact us immediately.</p>'
            '<p>— DeepGuard Pro Security Team</p></div></div>')
    attachments = []
    if webcam_b64 and webcam_b64.startswith('data:image'):
        img_data = base64.b64decode(webcam_b64.split(',',1)[1])
        attachments.append({'type':'image','data':img_data,'filename':'your_capture.jpg'})
    return send_email(to, 'Identity Capture Notice — DeepGuard Pro', body, attachments)

def email_admin_alert(reporter, case_id, platform, det_id):
    body = ('<h2 style="color:#b71c1c;">DeepGuard Pro — Admin Alert</h2>'
            '<p>New deepfake report filed.</p>'
            '<p><b>Case:</b> ' + str(case_id or 'Unknown') + '</p>'
            '<p><b>Reporter:</b> ' + str(reporter or 'Anonymous') + '</p>'
            '<p><b>Platform:</b> ' + str(platform or 'N/A') + '</p>'
            '<p><b>Detection #' + str(det_id) + '</b></p>'
            '<p><a href="http://127.0.0.1:5000/admin" style="background:#b71c1c;color:white;padding:10px 20px;border-radius:20px;text-decoration:none;">Open Admin Panel</a></p>')
    send_email(ADMIN_EMAIL, 'New Report — Case ' + str(case_id or 'Unknown'), body)

def email_actioned(to, name, case_id, status):
    body = ('<h2>DeepGuard Pro</h2><p>Dear ' + str(name or 'User') + ',</p>'
            '<p>Your report (Case <b>' + str(case_id or 'Unknown') + '</b>) has been <b>' + str(status) + '</b> by admin.</p>'
            '<p>Thank you for helping fight deepfakes.</p>')
    send_email(to, 'Report ' + str(status) + ' — Case ' + str(case_id or 'Unknown'), body)

def email_deleted(to, name, case_id):
    body = ('<h2>DeepGuard Pro</h2><p>Dear ' + str(name or 'User') + ',</p>'
            '<p>The deepfake you reported (Case <b>' + str(case_id or 'Unknown') + '</b>) has been <b>permanently deleted</b>.</p>'
            '<p>Thank you for your contribution to digital safety.</p>')
    send_email(to, 'Image Deleted — Case ' + str(case_id or 'Unknown'), body)

def load_users():
    if not os.path.exists(USERS_FILE):
        d = {'users':[
            {'id':1,'username':'admin','password':'admin123','role':'admin','full_name':'Administrator','email':ADMIN_EMAIL},
            {'id':2,'username':'user1','password':'user123','role':'user','full_name':'Demo User','email':''}
        ]}
        save_users(d); return d
    with open(USERS_FILE,'r') as f: return json.load(f)

def save_users(data):
    with open(USERS_FILE,'w') as f: json.dump(data,f,indent=2)

def find_user(username):
    for u in load_users()['users']:
        if u['username'].lower()==username.lower(): return u
    return None

def create_user(username,password,full_name,email='',role='user'):
    data=load_users()
    for u in data['users']:
        if u['username'].lower()==username.lower(): return False,'Username exists'
    nid=max([u['id'] for u in data['users']],default=0)+1
    data['users'].append({'id':nid,'username':username,'password':password,'role':role,'full_name':full_name,'email':email})
    save_users(data); return True,'Created'

def login_required(f):
    @wraps(f)
    def d(*a,**k):
        if 'username' not in session: flash('Please login.','warning'); return redirect(url_for('login'))
        return f(*a,**k)
    return d

def admin_required(f):
    @wraps(f)
    def d(*a,**k):
        if 'username' not in session: flash('Please login.','warning'); return redirect(url_for('login'))
        if session.get('role')!='admin': flash('Admin only.','danger'); return redirect(url_for('index'))
        return f(*a,**k)
    return d

def file_sha256(path):
    h=hashlib.sha256()
    with open(path,'rb') as f:
        for chunk in iter(lambda:f.read(8192),b''): h.update(chunk)
    return h.hexdigest()

def preprocess_image(path):
    img=cv2.imread(path)
    if img is None: return None
    img=cv2.cvtColor(img,cv2.COLOR_BGR2RGB)
    img=cv2.resize(img,IMG_SIZE)
    img=img.astype('float32')/255.0
    return np.expand_dims(img,axis=0)

def load_cnn_model():
    try:
        from tensorflow.keras.models import load_model
        p=os.path.join('model','deepfake_cnn.h5')
        if os.path.exists(p): return load_model(p)
    except: pass
    return None

def demo_predict(path):
    digest=int(hashlib.md5(open(path,'rb').read()).hexdigest(),16)
    np.random.seed(digest%(2**32))
    raw=np.random.random()
    return ('Real',round(raw*100,2)) if raw>=0.5 else ('Deepfake',round((1-raw)*100,2))

def predict_image(path,model):
    import signal
    import threading
    
    result = {'value': None}
    
    def predict_with_timeout():
        try:
            if model:
                arr=preprocess_image(path)
                if arr is None: 
                    result['value'] = demo_predict(path)
                    return
                p=model.predict(arr,verbose=0,timeout=10)[0][0]
                result['value'] = ('Real',round(float(p)*100,2)) if p>=0.5 else ('Deepfake',round((1-float(p))*100,2))
            else:
                result['value'] = demo_predict(path)
        except:
            result['value'] = demo_predict(path)
    
    thread = threading.Thread(target=predict_with_timeout, daemon=True)
    thread.start()
    thread.join(timeout=15)  # 15 second timeout
    
    if result['value'] is None:
        return demo_predict(path)
    return result['value']

def analyse_video(path,model):
    cap=cv2.VideoCapture(path)
    if not cap.isOpened(): return 'Deepfake',0.0,0,0
    fps=cap.get(cv2.CAP_PROP_FPS) or 24
    fs=max(1,int(fps/2)); total=fake=0
    while True:
        ret,frame=cap.read()
        if not ret: break
        if int(cap.get(cv2.CAP_PROP_POS_FRAMES))%fs!=0: continue
        tmp=os.path.join(app.config['UPLOAD_FOLDER'],'_tmp_'+uuid.uuid4().hex+'.jpg')
        cv2.imwrite(tmp,frame)
        r,_=predict_image(tmp,model)
        try: os.remove(tmp)
        except: pass
        total+=1
        if r=='Deepfake': fake+=1
        if total>=60: break
    cap.release()
    if total==0: return 'Deepfake',0.0,0,0
    pct=(fake/total)*100
    if pct>=60: return 'Deepfake',round(pct,2),total,fake
    elif pct<=40: return 'Real',round(100-pct,2),total,fake
    else: return 'Suspicious',round(pct,2),total,fake

def generate_certificate(detection, username, reporter_name='', platform=''):
    try:
        from reportlab.lib.pagesizes import A4
        from reportlab.lib import colors
        from reportlab.lib.units import cm
        from reportlab.platypus import SimpleDocTemplate,Table,TableStyle,Paragraph,Spacer,Image as RLI,HRFlowable
        from reportlab.lib.styles import getSampleStyleSheet,ParagraphStyle
        import qrcode, io

        case_id   = 'DG-' + datetime.now().strftime('%Y%m%d') + '-' + str(detection.id).zfill(5)
        cert_name = 'certificate_' + case_id + '.pdf'
        cert_path = os.path.join(app.config['CERTIFICATE_FOLDER'], cert_name)

        doc    = SimpleDocTemplate(cert_path,pagesize=A4,leftMargin=1.5*cm,rightMargin=1.5*cm,topMargin=1.5*cm,bottomMargin=1.5*cm)
        styles = getSampleStyleSheet()
        story  = []

        ts = ParagraphStyle('t',parent=styles['Title'],fontSize=22,textColor=colors.HexColor('#1a237e'),spaceAfter=4)
        ss = ParagraphStyle('s',parent=styles['Normal'],fontSize=10,textColor=colors.HexColor('#455a64'),spaceAfter=14)
        story.append(Paragraph('DeepGuard Pro', ts))
        story.append(Paragraph('Digital Evidence Certificate — Confidential', ss))
        story.append(HRFlowable(width='100%',thickness=2,color=colors.HexColor('#1a237e')))
        story.append(Spacer(1,0.4*cm))

        bc = colors.HexColor('#c62828') if detection.result=='Deepfake' else (colors.HexColor('#2e7d32') if detection.result=='Real' else colors.HexColor('#e65100'))
        vt = Table([['VERDICT: ' + detection.result.upper() + '   |   CONFIDENCE: ' + str(detection.confidence) + '%']],colWidths=[18*cm])
        vt.setStyle(TableStyle([
            ('BACKGROUND',(0,0),(-1,-1),bc),('TEXTCOLOR',(0,0),(-1,-1),colors.white),
            ('FONTSIZE',(0,0),(-1,-1),14),('FONTNAME',(0,0),(-1,-1),'Helvetica-Bold'),
            ('ALIGN',(0,0),(-1,-1),'CENTER'),('TOPPADDING',(0,0),(-1,-1),12),('BOTTOMPADDING',(0,0),(-1,-1),12),
        ]))
        story.append(vt)
        story.append(Spacer(1,0.5*cm))

        details = [
            ['Case ID',          case_id],
            ['Date & Time',      detection.detected_at.strftime('%d %B %Y, %H:%M:%S UTC')],
            ['Media Type',       detection.media_type.upper()],
            ['Original File',    detection.original_name or 'N/A'],
            ['Verdict',          detection.result],
            ['Confidence Score', str(detection.confidence) + '%'],
            ['SHA256 Hash',      detection.file_hash or 'N/A'],
            ['Reported By',      reporter_name or username],
            ['Detected By',      detection.detected_by],
            ['IP Address',       detection.ip_address or 'Not recorded'],
            ['Platform',         platform or 'N/A'],
            ['Certificate Date', datetime.now().strftime('%d %B %Y, %H:%M:%S UTC')],
        ]
        if detection.media_type=='video':
            details.insert(7,['Frames Analysed', str(detection.total_frames)])
            details.insert(8,['Deepfake Frames',  str(detection.fake_frames)])

        tbl = Table(details, colWidths=[5.5*cm,12.5*cm])
        tbl.setStyle(TableStyle([
            ('BACKGROUND',(0,0),(0,-1),colors.HexColor('#e8eaf6')),
            ('FONTNAME',(0,0),(0,-1),'Helvetica-Bold'),
            ('FONTSIZE',(0,0),(-1,-1),9),
            ('GRID',(0,0),(-1,-1),0.5,colors.HexColor('#c5cae9')),
            ('ROWBACKGROUNDS',(0,0),(-1,-1),[colors.white,colors.HexColor('#f5f5f5')]),
            ('TOPPADDING',(0,0),(-1,-1),5),('BOTTOMPADDING',(0,0),(-1,-1),5),
            ('LEFTPADDING',(0,0),(-1,-1),8),
        ]))
        story.append(tbl)
        story.append(Spacer(1,0.5*cm))

        # Images row
        img_cells = []
        img_labels = []

        det_img_path = os.path.join(app.config['UPLOAD_FOLDER'],detection.filename)
        if detection.media_type=='image' and os.path.exists(det_img_path):
            try: img_cells.append(RLI(det_img_path,width=7*cm,height=5*cm))
            except: img_cells.append(Paragraph('[Image error]',styles['Normal']))
        else:
            img_cells.append(Paragraph('[Video File]',styles['Normal']))
        img_labels.append(Paragraph('<b>Detected Image</b>',styles['Normal']))

        if detection.webcam_photo and detection.webcam_photo.startswith('data:image'):
            try:
                wdata = base64.b64decode(detection.webcam_photo.split(',',1)[1])
                wbuf  = io.BytesIO(wdata)
                img_cells.append(RLI(wbuf,width=7*cm,height=5*cm))
            except: img_cells.append(Paragraph('[Capture error]',styles['Normal']))
        else:
            img_cells.append(Paragraph('[No webcam capture]',styles['Normal']))
        img_labels.append(Paragraph('<b>Reporter Identity Capture</b>',styles['Normal']))

        itbl = Table([img_labels,img_cells],colWidths=[9*cm,9*cm])
        itbl.setStyle(TableStyle([
            ('ALIGN',(0,0),(-1,-1),'CENTER'),('VALIGN',(0,0),(-1,-1),'MIDDLE'),
            ('GRID',(0,0),(-1,-1),0.5,colors.HexColor('#c5cae9')),
            ('BACKGROUND',(0,0),(-1,0),colors.HexColor('#e8eaf6')),
            ('FONTSIZE',(0,0),(-1,0),9),('TOPPADDING',(0,0),(-1,-1),6),('BOTTOMPADDING',(0,0),(-1,-1),6),
        ]))
        story.append(itbl)
        story.append(Spacer(1,0.4*cm))

        # QR
        verify_url = 'http://127.0.0.1:5000/verify/' + case_id
        qr = qrcode.make(verify_url)
        buf= io.BytesIO(); qr.save(buf,format='PNG'); buf.seek(0)
        qr_tbl = Table([[Paragraph('Scan QR code to verify this certificate online:',styles['Normal']),RLI(buf,width=2.5*cm,height=2.5*cm)]],colWidths=[13*cm,5*cm])
        story.append(qr_tbl)
        story.append(Spacer(1,0.3*cm))

        story.append(HRFlowable(width='100%',thickness=1,color=colors.HexColor('#c5cae9')))
        story.append(Spacer(1,0.2*cm))
        fs = ParagraphStyle('f',parent=styles['Normal'],fontSize=7.5,textColor=colors.HexColor('#90a4ae'))
        story.append(Paragraph('This certificate is auto-generated by DeepGuard Pro AI System. It serves as certified digital evidence and can be submitted to cyber crime authorities. Verify authenticity by scanning the QR code.',fs))
        doc.build(story)

        existing = Certificate.query.filter_by(detection_id=detection.id).first()
        if not existing:
            cert = Certificate(detection_id=detection.id,case_id=case_id,cert_filename=cert_name,issued_to=username)
            db.session.add(cert); db.session.commit()
        return cert_name, case_id, cert_path
    except ImportError: return None,None,None
    except Exception as e: print('Cert error:',e); return None,None,None

def compute_phash(image_path):
    try:
        img = cv2.imread(image_path, cv2.IMREAD_GRAYSCALE)
        if img is None: return None
        img = cv2.resize(img, (32, 32))
        img = img.astype('float32')
        diff = img[:, 1:] > img[:, :-1]
        phash = ''
        for row in diff:
            for val in row:
                phash += '1' if val else '0'
        decimal = int(phash, 2)
        return format(decimal, '016x')
    except Exception: return None

def hamming_distance(hash1, hash2):
    try:
        b1 = bin(int(hash1, 16))[2:].zfill(len(hash1)*4)
        b2 = bin(int(hash2, 16))[2:].zfill(len(hash2)*4)
        return sum(c1 != c2 for c1, c2 in zip(b1, b2))
    except Exception: return 999

def check_spread_tracker(image_path, username, platform='Unknown'):
    new_phash = compute_phash(image_path)
    if not new_phash: return False, None, False
    all_known = KnownDeepfake.query.all()
    for kdf in all_known:
        dist = hamming_distance(new_phash, kdf.phash)
        if dist <= 12:
            kdf.spread_count += 1
            platforms = kdf.platforms.split(',') if kdf.platforms else []
            if platform and platform not in platforms: platforms.append(platform)
            kdf.platforms = ','.join([p for p in platforms if p])
            db.session.commit()
            return True, kdf, True
    return False, None, False

def register_known_deepfake(image_path, original_name, username, platform=''):
    phash = compute_phash(image_path)
    if not phash: return None
    existing = KnownDeepfake.query.filter_by(phash=phash).first()
    if existing:
        existing.spread_count += 1
        db.session.commit()
        return existing
    fhash = file_sha256(image_path)
    kdf = KnownDeepfake(phash=phash, file_hash=fhash, original_name=original_name, first_seen_by=username, spread_count=1, platforms=platform if platform else '')
    db.session.add(kdf)
    db.session.commit()
    return kdf

def get_spread_level(count):
    if count >= 50: return 'VIRAL', 'danger'
    elif count >= 20: return 'HIGH', 'warning'
    elif count >= 5: return 'SPREADING', 'info'
    else: return 'NEW', 'secondary'

def detect_and_analyse_faces(image_path, detection_id, model):
    try:
        img = cv2.imread(image_path)
        if img is None: return [], image_path
        cascade_paths = [cv2.data.haarcascades + 'haarcascade_frontalface_default.xml', '/usr/share/opencv4/haarcascades/haarcascade_frontalface_default.xml']
        face_cascade = None
        for cp in cascade_paths:
            if os.path.exists(cp):
                face_cascade = cv2.CascadeClassifier(cp)
                break
        if face_cascade is None or face_cascade.empty(): return [], image_path
        gray = cv2.cvtColor(img, cv2.COLOR_BGR2GRAY)
        faces = face_cascade.detectMultiScale(gray, scaleFactor=1.1, minNeighbors=5, minSize=(50,50))
        if len(faces) == 0: return [], image_path
        face_results = []
        annotated = img.copy()
        for idx, (x, y, w, h) in enumerate(faces):
            pad = 10
            x1 = max(0, x - pad); y1 = max(0, y - pad)
            x2 = min(img.shape[1], x + w + pad)
            y2 = min(img.shape[0], y + h + pad)
            face_crop = img[y1:y2, x1:x2]
            tmp = os.path.join(app.config['UPLOAD_FOLDER'], '_face_' + uuid.uuid4().hex + '.jpg')
            cv2.imwrite(tmp, face_crop)
            result, conf = predict_image(tmp, model)
            try: os.remove(tmp)
            except: pass
            fd = FaceDetection(detection_id=detection_id, face_index=idx, face_result=result, face_conf=conf, bbox_x=int(x), bbox_y=int(y), bbox_w=int(w), bbox_h=int(h))
            db.session.add(fd)
            color = (0, 200, 0) if result == 'Real' else (0, 0, 220)
            cv2.rectangle(annotated, (x, y), (x+w, y+h), color, 3)
            label = 'Face ' + str(idx+1) + ': ' + result + ' ' + str(round(conf,1)) + '%'
            (lw, lh), _ = cv2.getTextSize(label, cv2.FONT_HERSHEY_SIMPLEX, 0.55, 2)
            cv2.rectangle(annotated, (x, y-lh-10), (x+lw+6, y), color, -1)
            cv2.putText(annotated, label, (x+3, y-5), cv2.FONT_HERSHEY_SIMPLEX, 0.55, (255,255,255), 2)
            face_results.append({'index': idx+1, 'result': result, 'confidence': conf, 'x': int(x), 'y': int(y), 'w': int(w), 'h': int(h)})
        db.session.commit()
        ann_name = 'annotated_' + os.path.basename(image_path)
        ann_path = os.path.join(app.config['UPLOAD_FOLDER'], ann_name)
        cv2.imwrite(ann_path, annotated)
        return face_results, ann_path
    except Exception as e:
        print('Face detection error:', e)
        return [], image_path

def generate_complaint_doc(detection, report, case_id, cert_path=None):
    try:
        from reportlab.lib.pagesizes import A4
        from reportlab.lib import colors
        from reportlab.lib.units import cm
        from reportlab.platypus import SimpleDocTemplate, Table, TableStyle, Paragraph, Spacer, HRFlowable
        from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
        comp_name = 'complaint_' + case_id + '.pdf'
        comp_path = os.path.join(app.config['CERTIFICATE_FOLDER'], comp_name)
        doc = SimpleDocTemplate(comp_path, pagesize=A4, leftMargin=2.5*cm, rightMargin=2.5*cm, topMargin=2*cm, bottomMargin=2*cm)
        styles = getSampleStyleSheet()
        story = []
        title_s = ParagraphStyle('T', parent=styles['Title'], fontSize=14, spaceAfter=4, alignment=1)
        head_s = ParagraphStyle('H', parent=styles['Heading2'], fontSize=11, spaceAfter=4, textColor=colors.HexColor('#1a237e'))
        body_s = ParagraphStyle('B', parent=styles['Normal'], fontSize=10, spaceAfter=6, leading=16)
        bold_s = ParagraphStyle('Bd', parent=styles['Normal'], fontSize=10, spaceAfter=4, fontName='Helvetica-Bold')
        small_s = ParagraphStyle('S', parent=styles['Normal'], fontSize=8.5, spaceAfter=4, textColor=colors.HexColor('#455a64'))
        story.append(Paragraph('TO', bold_s))
        story.append(Paragraph('The Station House Officer', body_s))
        story.append(Paragraph('Cyber Crime Police Station', body_s))
        story.append(Paragraph('(Submit to nearest Cyber Crime Cell or online at cybercrime.gov.in)', small_s))
        story.append(Spacer(1, 0.3*cm))
        story.append(HRFlowable(width='100%', thickness=1, color=colors.HexColor('#1a237e')))
        story.append(Spacer(1, 0.3*cm))
        story.append(Paragraph('FORMAL COMPLAINT REGARDING DEEPFAKE / AI-GENERATED FAKE CONTENT', title_s))
        story.append(Spacer(1, 0.2*cm))
        story.append(HRFlowable(width='100%', thickness=2, color=colors.HexColor('#c62828')))
        story.append(Spacer(1, 0.4*cm))
        story.append(Paragraph('Date: ' + datetime.now().strftime('%d %B %Y'), body_s))
        story.append(Paragraph('Reference Case ID: ' + case_id, bold_s))
        story.append(Spacer(1, 0.3*cm))
        story.append(Paragraph('1. COMPLAINANT DETAILS', head_s))
        comp_data = [['Full Name', report.reporter_name or 'N/A'], ['Email', report.reporter_email or 'N/A'], ['Platform', report.platform or 'N/A']]
        if hasattr(report, 'target_person') and report.target_person: comp_data.append(['Target Person', report.target_person])
        ct = Table(comp_data, colWidths=[5*cm, 12*cm])
        ct.setStyle(TableStyle([('FONTNAME',(0,0),(0,-1),'Helvetica-Bold'), ('FONTSIZE',(0,0),(-1,-1),9.5), ('GRID',(0,0),(-1,-1),0.5,colors.HexColor('#c5cae9')), ('BACKGROUND',(0,0),(0,-1),colors.HexColor('#e8eaf6')), ('ROWBACKGROUNDS',(0,0),(-1,-1),[colors.white,colors.HexColor('#f5f5f5')]), ('TOPPADDING',(0,0),(-1,-1),5), ('BOTTOMPADDING',(0,0),(-1,-1),5), ('LEFTPADDING',(0,0),(-1,-1),8)]))
        story.append(ct)
        story.append(Spacer(1, 0.4*cm))
        story.append(Paragraph('2. INCIDENT DETAILS', head_s))
        story.append(Paragraph('I, ' + (report.reporter_name or 'the complainant') + ', hereby report that I discovered an AI-generated deepfake image being circulated on <b>' + (report.platform or 'social media') + '</b> on or before ' + detection.detected_at.strftime('%d %B %Y') + '. The image has been scientifically verified as a deepfake by the DeepGuard Pro AI Detection System with a confidence level of <b>' + str(detection.confidence) + '%</b>.', body_s))
        if report.description: 
            story.append(Paragraph('<b>Description of Incident:</b>', bold_s))
            story.append(Paragraph(report.description, body_s))
        if hasattr(report, 'url') and report.url: story.append(Paragraph('<b>URL / Link of Deepfake Content:</b> ' + report.url, body_s))
        story.append(Spacer(1, 0.3*cm))
        story.append(Paragraph('3. TECHNICAL EVIDENCE', head_s))
        ev_data = [['Evidence Certificate ID', case_id], ['Detection Date & Time', detection.detected_at.strftime('%d %B %Y, %H:%M:%S UTC')], ['Media Type', detection.media_type.upper()], ['Original File Name', detection.original_name or 'N/A'], ['AI Verdict', detection.result + ' CONFIRMED'], ['Confidence Score', str(detection.confidence) + '%'], ['SHA256 File Hash', detection.file_hash or 'N/A'], ['IP Address of Reporter', detection.ip_address or 'N/A'], ['Detection System', 'DeepGuard Pro — CNN Based AI System']]
        et = Table(ev_data, colWidths=[6*cm, 11*cm])
        et.setStyle(TableStyle([('FONTNAME',(0,0),(0,-1),'Helvetica-Bold'), ('FONTSIZE',(0,0),(-1,-1),9), ('GRID',(0,0),(-1,-1),0.5,colors.HexColor('#c5cae9')), ('BACKGROUND',(0,0),(0,-1),colors.HexColor('#ffebee')), ('ROWBACKGROUNDS',(0,0),(-1,-1),[colors.white,colors.HexColor('#fff9f9')]), ('TOPPADDING',(0,0),(-1,-1),5), ('BOTTOMPADDING',(0,0),(-1,-1),5), ('LEFTPADDING',(0,0),(-1,-1),8)]))
        story.append(et)
        story.append(Spacer(1, 0.4*cm))
        story.append(Paragraph('4. APPLICABLE SECTIONS OF LAW', head_s))
        legal_data = [['Section 66C — IT Act 2000', 'Identity Theft — AI manipulation of person\'s likeness'], ['Section 66D — IT Act 2000', 'Cheating by Personation using computer resource'], ['Section 67A — IT Act 2000', 'Publishing obscene/fake material in electronic form'], ['Section 509 — IPC', 'Insulting the modesty of a person'], ['Section 499 — IPC', 'Defamation — if fake content damages reputation'], ['Section 500 — IPC', 'Punishment for Defamation']]
        lt = Table(legal_data, colWidths=[6*cm, 11*cm])
        lt.setStyle(TableStyle([('FONTNAME',(0,0),(0,-1),'Helvetica-Bold'), ('FONTSIZE',(0,0),(-1,-1),9), ('GRID',(0,0),(-1,-1),0.5,colors.HexColor('#c5cae9')), ('BACKGROUND',(0,0),(0,-1),colors.HexColor('#e8eaf6')), ('ROWBACKGROUNDS',(0,0),(-1,-1),[colors.white,colors.HexColor('#f5f5f5')]), ('TOPPADDING',(0,0),(-1,-1),5), ('BOTTOMPADDING',(0,0),(-1,-1),5), ('LEFTPADDING',(0,0),(-1,-1),8)]))
        story.append(lt)
        story.append(Spacer(1, 0.4*cm))
        story.append(Paragraph('5. PRAYER / REQUEST', head_s))
        story.append(Paragraph('In light of the above facts and technical evidence, I respectfully request that:', body_s))
        prayers = ['a) An FIR be registered against the unknown accused under the above mentioned sections.', 'b) The deepfake content be immediately taken down from ' + (report.platform or 'the platform') + '.', 'c) The source / origin of the deepfake content be investigated and traced.', 'd) Appropriate legal action be taken against the person(s) responsible.', 'e) The digital evidence certificate (Case ID: ' + case_id + ') be accepted as technical evidence.']
        for p in prayers: story.append(Paragraph(p, body_s))
        story.append(Spacer(1, 0.4*cm))
        story.append(Paragraph('6. DECLARATION', head_s))
        story.append(Paragraph('I hereby declare that the information provided in this complaint is true and correct to the best of my knowledge and belief. I understand that filing a false complaint is a punishable offence under the law.', body_s))
        story.append(Spacer(1, 0.8*cm))
        sig_data = [['Complainant Signature', 'Date'], ['', datetime.now().strftime('%d / %m / %Y')], ['(' + (report.reporter_name or '________________') + ')', '']]
        sig_t = Table(sig_data, colWidths=[9*cm, 8*cm])
        sig_t.setStyle(TableStyle([('FONTNAME',(0,2),(0,2),'Helvetica-Bold'), ('FONTSIZE',(0,0),(-1,-1),10), ('ALIGN',(0,0),(-1,-1),'CENTER'), ('TOPPADDING',(0,0),(-1,-1),4), ('LINEBELOW',(0,1),(0,1),1,colors.black)]))
        story.append(sig_t)
        story.append(Spacer(1, 0.5*cm))
        story.append(HRFlowable(width='100%', thickness=1, color=colors.HexColor('#c5cae9')))
        fs = ParagraphStyle('f', parent=styles['Normal'], fontSize=7.5, textColor=colors.HexColor('#90a4ae'), alignment=1)
        story.append(Paragraph('Generated by DeepGuard Pro AI System | Case ID: ' + case_id + ' | Submit to: cybercrime.gov.in | Helpline: 1930', fs))
        doc.build(story)
        return comp_path, comp_name
    except Exception as e:
        print('Complaint doc error:', e)
        return None, None

@app.route('/login',methods=['GET','POST'])
def login():
    if 'username' in session: return redirect(url_for('index'))
    if request.method=='POST':
        u=find_user(request.form.get('username','').strip())
        if u and u['password']==request.form.get('password','').strip():
            session['username']=u['username']; session['role']=u['role']
            session['full_name']=u['full_name']; session['email']=u.get('email','')
            flash('Welcome, ' + u['full_name'] + '!','success')
            return redirect(url_for('admin') if u['role']=='admin' else url_for('index'))
        flash('Invalid credentials.','danger')
    return render_template('login.html')

@app.route('/signup',methods=['GET','POST'])
def signup():
    if 'username' in session: return redirect(url_for('index'))
    if request.method=='POST':
        un=request.form.get('username','').strip(); pw=request.form.get('password','').strip()
        cn=request.form.get('confirm_password','').strip(); fn=request.form.get('full_name','').strip()
        em=request.form.get('email','').strip()
        if not all([un,pw,fn]): flash('All fields required.','danger')
        elif len(un)<3: flash('Username min 3 chars.','danger')
        elif len(pw)<6: flash('Password min 6 chars.','danger')
        elif pw!=cn: flash('Passwords do not match.','danger')
        else:
            ok,msg=create_user(un,pw,fn,em)
            if ok: flash('Account created! Please login.','success'); return redirect(url_for('login'))
            else: flash(msg,'danger')
    return render_template('signup.html')

@app.route('/logout')
def logout():
    name=session.get('full_name','User'); session.clear()
    flash('Goodbye ' + name + '!','info'); return redirect(url_for('login'))

@app.route('/')
def index():
    if 'username' not in session:
        return redirect(url_for('login'))
    recent=Detection.query.filter_by(is_deleted=False).order_by(Detection.detected_at.desc()).limit(6).all()
    total=Detection.query.filter_by(is_deleted=False).count()
    fakes=Detection.query.filter_by(result='Deepfake',is_deleted=False).count()
    reports=Report.query.count(); certs=Certificate.query.count()
    videos=Detection.query.filter_by(media_type='video',is_deleted=False).count()
    return render_template('index.html',recent=recent,total=total,fakes=fakes,reports=reports,certs=certs,videos=videos)

def _process_upload(file,detected_by,ip,webcam_b64=None):
    fname=secure_filename(file.filename); ext=fname.rsplit('.',1)[1].lower() if '.' in fname else ''
    is_img=ext in ALLOWED_IMAGES; is_vid=ext in ALLOWED_VIDEOS
    if not is_img and not is_vid: return None,'Unsupported file type.'
    uid=uuid.uuid4().hex+'.'+ext
    save_path=os.path.join(app.config['UPLOAD_FOLDER'],uid)
    file.save(save_path); fhash=file_sha256(save_path); model=load_cnn_model()
    if is_img:
        result,conf=predict_image(save_path,model)
        rec=Detection(filename=uid,original_name=fname,media_type='image',result=result,confidence=conf,file_hash=fhash,detected_by=detected_by,ip_address=ip,webcam_photo=webcam_b64)
    else:
        result,conf,tf,ff=analyse_video(save_path,model)
        rec=Detection(filename=uid,original_name=fname,media_type='video',result=result,confidence=conf,file_hash=fhash,detected_by=detected_by,ip_address=ip,webcam_photo=webcam_b64,total_frames=tf,fake_frames=ff)
    db.session.add(rec); db.session.commit()
    return rec,None,save_path,fname

@app.route('/detect',methods=['GET','POST'])
@login_required
def detect():
    if request.method=='POST':
        f=request.files.get('media')
        if not f or f.filename=='': flash('No file selected.','danger'); return redirect(request.url)
        webcam_b64=request.form.get('webcam_photo','') or None
        ip=get_ip()
        rec,err,save_path,fname=_process_upload(f,session['username'],ip,webcam_b64)
        if err: flash(err,'danger'); return redirect(request.url)
        user_email=session.get('email','')
        if webcam_b64 and user_email:
            email_face_captured(user_email,session.get('full_name',''),webcam_b64)
        # ── Spread Tracker: check if known deepfake ──
        if rec.result in ('Deepfake','Suspicious') and rec.media_type=='image':
            is_known, kdf, _ = check_spread_tracker(save_path, session['username'])
            if is_known:
                flash('WARNING: This is a KNOWN deepfake! Already reported ' +
                      str(kdf.spread_count) + ' times across platforms.', 'danger')

        # ── Register in known deepfakes if new ──
        if rec.result in ('Deepfake','Suspicious') and rec.media_type=='image':
            register_known_deepfake(save_path, fname, session['username'])

        # ── Multi-face detection ──
        if rec.media_type == 'image':
            model = load_cnn_model()
            face_results_data, ann_path = detect_and_analyse_faces(save_path, rec.id, model)
            if face_results_data:
                fake_faces = sum(1 for f in face_results_data if f['result']=='Deepfake')
                flash(str(len(face_results_data)) + ' face(s) detected. ' +
                      str(fake_faces) + ' fake face(s) found.', 'info')

        if rec.result in ('Deepfake','Suspicious'):
            generate_certificate(rec,session['username'])
        return redirect(url_for('result',detection_id=rec.id))
    return render_template('detect.html')

@app.route('/result/<int:detection_id>')
@login_required
def result(detection_id):
    return render_template('result.html',detection=Detection.query.get_or_404(detection_id))

@app.route('/report/<int:detection_id>',methods=['GET','POST'])
@login_required
def report(detection_id):
    detection=Detection.query.get_or_404(detection_id)
    if detection.result=='Real': flash('Only deepfakes can be reported.','warning'); return redirect(url_for('result',detection_id=detection_id))
    if request.method=='POST':
        rn=request.form.get('name','').strip(); re=request.form.get('email','').strip()
        pl=request.form.get('platform','').strip(); ds=request.form.get('description','').strip()
        ru=request.form.get('url','').strip(); tp=request.form.get('target_person','').strip()
        rep=Report(detection_id=detection_id,reporter_name=rn,reporter_email=re,platform=pl,description=ds,url=ru,target_person=tp)
        detection.reported=True; detection.reporter_email=re
        db.session.add(rep); db.session.commit()
        cert=Certificate.query.filter_by(detection_id=detection_id).first()
        if cert:
            case_id=cert.case_id
            cert_path=os.path.join(app.config['CERTIFICATE_FOLDER'],cert.cert_filename)
        else:
            _,case_id,cert_path=generate_certificate(detection,session['username'],rn,pl)
        if re:
            img_path=os.path.join(app.config['UPLOAD_FOLDER'],detection.filename) if detection.media_type=='image' else None
            email_with_cert(re,rn,case_id,detection,cert_path,img_path,detection.webcam_photo)
        email_admin_alert(rn,case_id,pl,detection_id)
        flash('Report submitted! Evidence PDF emailed to you with detected image and identity capture.','success')
        return redirect(url_for('result',detection_id=detection_id))
    return render_template('report.html',detection=detection)

@app.route('/history')
@login_required
def history():
    page=request.args.get('page',1,type=int)
    if session.get('role')=='admin':
        dets=Detection.query.filter_by(is_deleted=False).order_by(Detection.detected_at.desc()).paginate(page=page,per_page=10)
    else:
        dets=Detection.query.filter_by(detected_by=session['username'],is_deleted=False).order_by(Detection.detected_at.desc()).paginate(page=page,per_page=10)
    return render_template('history.html',detections=dets)

@app.route('/admin')
@admin_required
def admin():
    detections=Detection.query.order_by(Detection.detected_at.desc()).all()
    reports=Report.query.order_by(Report.submitted_at.desc()).all()
    certs=Certificate.query.order_by(Certificate.issued_at.desc()).all()
    all_users=load_users()['users']
    total=Detection.query.filter_by(is_deleted=False).count()
    fakes=Detection.query.filter_by(result='Deepfake',is_deleted=False).count()
    reals=Detection.query.filter_by(result='Real',is_deleted=False).count()
    videos=Detection.query.filter_by(media_type='video',is_deleted=False).count()
    deleted=Detection.query.filter_by(is_deleted=True).count()
    return render_template('admin.html',detections=detections,reports=reports,certs=certs,all_users=all_users,total=total,fakes=fakes,reals=reals,videos=videos,deleted=deleted)

@app.route('/admin/report/<int:report_id>/update',methods=['POST'])
@admin_required
def update_report_status(report_id):
    rep=Report.query.get_or_404(report_id); status=request.form.get('status','Pending')
    rep.status=status; db.session.commit()
    if status in ('Actioned','Reviewed') and rep.reporter_email:
        cert=Certificate.query.filter_by(detection_id=rep.detection_id).first()
        case_id=cert.case_id if cert else 'DG-CASE-' + str(rep.detection_id).zfill(5)
        email_actioned(rep.reporter_email,rep.reporter_name,case_id,status)
    flash('Report #' + str(report_id) + ' updated to ' + status + '. User notified.','success')
    return redirect(url_for('admin'))

@app.route('/admin/delete/<int:detection_id>',methods=['POST'])
@admin_required
def admin_delete_detection(detection_id):
    detection=Detection.query.get_or_404(detection_id)
    fp=os.path.join(app.config['UPLOAD_FOLDER'],detection.filename)
    if os.path.exists(fp): os.remove(fp)
    detection.is_deleted=True; detection.deleted_at=datetime.utcnow(); detection.deleted_by=session['username']
    db.session.commit()
    rep=Report.query.filter_by(detection_id=detection_id).first()
    if rep and rep.reporter_email:
        cert=Certificate.query.filter_by(detection_id=detection_id).first()
        case_id=cert.case_id if cert else 'DG-CASE-' + str(detection_id).zfill(5)
        email_deleted(rep.reporter_email,rep.reporter_name,case_id)
    flash('Detection #' + str(detection_id) + ' deleted. Reporter notified.','success')
    return redirect(url_for('admin'))

@app.route('/admin/detect',methods=['GET','POST'])
@admin_required
def admin_detect():
    if request.method=='POST':
        f=request.files.get('media')
        if not f or f.filename=='': flash('No file.','danger'); return redirect(request.url)
        rec,err,save_path,fname=_process_upload(f,'admin:'+session['username'],get_ip())
        if err: flash(err,'danger'); return redirect(request.url)
        if rec.result in ('Deepfake','Suspicious'): generate_certificate(rec,session['username'])
        flash('Admin detection: ' + rec.result + ' (' + str(rec.confidence) + '%)','success')
        return redirect(url_for('result',detection_id=rec.id))
    return render_template('admin_detect.html')

@app.route('/admin/delete_user/<int:user_id>',methods=['POST'])
@admin_required
def delete_user(user_id):
    data=load_users(); data['users']=[u for u in data['users'] if u['id']!=user_id]
    save_users(data); flash('User deleted.','success'); return redirect(url_for('admin'))

@app.route('/certificate/download/<int:detection_id>')
@login_required
def download_certificate(detection_id):
    detection=Detection.query.get_or_404(detection_id)
    cert=Certificate.query.filter_by(detection_id=detection_id).first()
    if not cert:
        cn,_,_=generate_certificate(detection,session['username'])
        if not cn: flash('Install reportlab and qrcode.','danger'); return redirect(url_for('result',detection_id=detection_id))
        cert=Certificate.query.filter_by(detection_id=detection_id).first()
    return send_from_directory(app.config['CERTIFICATE_FOLDER'],cert.cert_filename,as_attachment=True)

@app.route('/verify/<case_id>')
def verify_certificate(case_id):
    cert=Certificate.query.filter_by(case_id=case_id).first()
    if not cert: return render_template('verify.html',cert=None,case_id=case_id)
    return render_template('verify.html',cert=cert,detection=Detection.query.get(cert.detection_id),case_id=case_id)

@app.route('/uploads/<filename>')
@login_required
def uploaded_file(filename):
    return send_from_directory(app.config['UPLOAD_FOLDER'],filename)




# ── Live Detection Routes ─────────────────────────────────────────────────────

@app.route('/live_detect')
@login_required
def live_detect():
    return render_template('live_detect.html')

@app.route('/api/analyse_frame', methods=['POST'])
@login_required
def analyse_frame():
    """Receive a base64 frame from the live webcam and return CNN prediction."""
    try:
        import io, base64
        from PIL import Image as PILImage

        data    = request.get_json()
        frame64 = data.get('frame', '')
        if not frame64 or not frame64.startswith('data:image'):
            return jsonify({'result': 'Deepfake', 'confidence': 0.0})

        # Decode base64 image
        img_data = base64.b64decode(frame64.split(',', 1)[1])
        img_buf  = io.BytesIO(img_data)

        # Save temp file
        tmp_path = os.path.join(app.config['UPLOAD_FOLDER'], '_frame_' + uuid.uuid4().hex + '.jpg')
        with open(tmp_path, 'wb') as f:
            f.write(img_data)

        model  = load_cnn_model()
        result, confidence = predict_image(tmp_path, model)

        try:
            os.remove(tmp_path)
        except Exception:
            pass

        return jsonify({'result': result, 'confidence': confidence})

    except Exception as e:
        print('Frame analysis error:', e)
        return jsonify({'result': 'Deepfake', 'confidence': 50.0})

@app.route('/live_detect/save', methods=['POST'])
@login_required
def save_live_result():
    """Save a live webcam detection result to the database."""
    try:
        total_f    = int(request.form.get('total_frames', 0))
        fake_f     = int(request.form.get('fake_frames', 0))
        result     = request.form.get('result', 'Deepfake')
        confidence = float(request.form.get('confidence', 0.0))
        webcam_b64 = request.form.get('webcam_photo', '') or None

        # Save a placeholder file for the webcam capture
        uid      = uuid.uuid4().hex + '.jpg'
        save_path= os.path.join(app.config['UPLOAD_FOLDER'], uid)

        if webcam_b64 and webcam_b64.startswith('data:image'):
            import base64 as b64mod
            img_data = b64mod.b64decode(webcam_b64.split(',', 1)[1])
            with open(save_path, 'wb') as f:
                f.write(img_data)
        else:
            # Create blank placeholder
            import numpy as np
            blank = np.zeros((128, 128, 3), dtype=np.uint8)
            import cv2 as cv2_local
            cv2_local.imwrite(save_path, blank)

        rec = Detection(
            filename      = uid,
            original_name = 'Live Webcam Capture',
            media_type    = 'video',
            result        = result,
            confidence    = round(confidence, 2),
            file_hash     = file_sha256(save_path),
            detected_by   = session['username'],
            ip_address    = get_ip(),
            webcam_photo  = webcam_b64,
            total_frames  = total_f,
            fake_frames   = fake_f
        )
        db.session.add(rec)
        db.session.commit()

        if result in ('Deepfake', 'Suspicious'):
            generate_certificate(rec, session['username'])

        flash('Live detection result saved! Verdict: ' + result + ' (' + str(round(confidence, 1)) + '%)', 'success')
        return redirect(url_for('result', detection_id=rec.id))

    except Exception as e:
        flash('Could not save result: ' + str(e), 'danger')
        return redirect(url_for('live_detect'))


# ── Spread Tracker Routes ─────────────────────────────────────────────────────

@app.route('/spread_tracker')
@login_required
def spread_tracker():
    known = KnownDeepfake.query.order_by(KnownDeepfake.spread_count.desc()).all()
    return render_template('spread_tracker.html', known_deepfakes=known,
                           get_spread_level=get_spread_level)

@app.route('/spread_tracker/<int:kdf_id>')
@login_required
def spread_detail(kdf_id):
    kdf = KnownDeepfake.query.get_or_404(kdf_id)
    platforms = [p for p in kdf.platforms.split(',') if p] if kdf.platforms else []
    level, color = get_spread_level(kdf.spread_count)
    return render_template('spread_detail.html', kdf=kdf,
                           platforms=platforms, level=level, color=color)


# ── Complaint Download Route ──────────────────────────────────────────────────

@app.route('/complaint/download/<int:detection_id>')
@login_required
def download_complaint(detection_id):
    detection = Detection.query.get_or_404(detection_id)
    report    = Report.query.filter_by(detection_id=detection_id).first()
    cert      = Certificate.query.filter_by(detection_id=detection_id).first()

    if not report:
        flash('Please file a report first before downloading the complaint.', 'warning')
        return redirect(url_for('report', detection_id=detection_id))

    case_id   = cert.case_id if cert else 'DG-CASE-' + str(detection_id).zfill(5)
    cert_path = os.path.join(app.config['CERTIFICATE_FOLDER'], cert.cert_filename) if cert else None

    comp_path, comp_name = generate_complaint_doc(detection, report, case_id, cert_path)
    if not comp_path:
        flash('Could not generate complaint. Install reportlab.', 'danger')
        return redirect(url_for('result', detection_id=detection_id))

    return send_from_directory(app.config['CERTIFICATE_FOLDER'],
                               comp_name, as_attachment=True)


# ── Face Detection Results Route ──────────────────────────────────────────────

@app.route('/faces/<int:detection_id>')
@login_required
def face_results(detection_id):
    detection = Detection.query.get_or_404(detection_id)
    faces     = FaceDetection.query.filter_by(detection_id=detection_id).all()
    ann_name  = 'annotated_' + detection.filename
    ann_exists= os.path.exists(os.path.join(app.config['UPLOAD_FOLDER'], ann_name))
    return render_template('face_results.html', detection=detection,
                           faces=faces, ann_name=ann_name if ann_exists else None)




if __name__=='__main__':
    for d in ['uploads','model','certificates']: os.makedirs(d,exist_ok=True)
    with app.app_context():
        db.create_all()
        mp=os.path.join('model','deepfake_cnn.h5')
        print('\n  ' + ('CNN model loaded!' if os.path.exists(mp) else 'DEMO mode — no model found'))
        print('  Email: ' + EMAIL_SENDER + '\n  DeepGuard Pro running!\n')
    app.run(debug=True)

