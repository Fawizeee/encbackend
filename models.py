from flask_sqlalchemy import SQLAlchemy
from datetime import datetime

db = SQLAlchemy()

class User(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String, unique=True, nullable=False)
    password_hash = db.Column(db.String, nullable=False)

class Device(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    device_id = db.Column(db.String, unique=True, nullable=False)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)

class FileKey(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    file_identifier = db.Column(db.String, nullable=False)
    encrypted_key = db.Column(db.String, nullable=False)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    device_id = db.Column(db.Integer, db.ForeignKey('device.id'), nullable=False)

class SharedFile(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    file_identifier = db.Column(db.String, unique=True, nullable=False)
    original_filename = db.Column(db.String, nullable=False)  # The actual filename when uploaded
    display_filename = db.Column(db.String, nullable=False)   # The name shown to other users (searchable)
    file_size = db.Column(db.Integer, nullable=True)
    encrypted_content = db.Column(db.Text, nullable=False)  # Store the encrypted file content
    encrypted_key = db.Column(db.String, nullable=False)  # AES key for this file
    uploader_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    upload_date = db.Column(db.DateTime, default=datetime.utcnow)
    download_count = db.Column(db.Integer, default=0)
    is_active = db.Column(db.Boolean, default=True)
    deleted_date = db.Column(db.DateTime, nullable=True)
    last_renamed = db.Column(db.DateTime, nullable=True)  # Track when file was last renamed
    
    # Relationships
    uploader = db.relationship('User', backref=db.backref('shared_files', lazy=True))

class FileDownload(db.Model):
    """Track who downloaded which files for cleanup notifications"""
    id = db.Column(db.Integer, primary_key=True)
    shared_file_id = db.Column(db.Integer, db.ForeignKey('shared_file.id'), nullable=False)
    downloader_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    download_date = db.Column(db.DateTime, default=datetime.utcnow)
    local_file_path = db.Column(db.String, nullable=True)  # Path where user saved the file
    
    # Relationships
    shared_file = db.relationship('SharedFile', backref=db.backref('downloads', lazy=True))
    downloader = db.relationship('User', backref=db.backref('downloaded_files', lazy=True))

class DeletionNotification(db.Model):
    """Notifications for users about deleted files they downloaded"""
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    shared_file_id = db.Column(db.Integer, db.ForeignKey('shared_file.id'), nullable=False)
    original_filename = db.Column(db.String, nullable=False)
    uploader_username = db.Column(db.String, nullable=False)
    notification_date = db.Column(db.DateTime, default=datetime.utcnow)
    is_read = db.Column(db.Boolean, default=False)
    local_file_cleaned = db.Column(db.Boolean, default=False)
    
    # Relationships
    user = db.relationship('User', backref=db.backref('deletion_notifications', lazy=True))
    shared_file = db.relationship('SharedFile')