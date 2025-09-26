from flask import Flask, request, jsonify
from config import Config
from models import db, User, Device, FileKey, SharedFile, FileDownload, DeletionNotification
import bcrypt
import jwt
import datetime
from functools import wraps
import uuid
import os
from sqlalchemy.exc import IntegrityError
from sqlalchemy import or_
from flask_sqlalchemy import SQLAlchemy
from flask_migrate import Migrate



app = Flask(__name__)
app.config.from_object(Config)
migrate = Migrate(app, db)
db.init_app(app)
migrate.init_app(app, db)

def token_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        token = None
        if 'x-access-token' in request.headers:
            token = request.headers['x-access-token']
        if not token:
            return jsonify({'message': 'Token is missing!'}), 401
        try:
            data = jwt.decode(token, app.config['SECRET_KEY'], algorithms=["HS256"])
            current_user = User.query.get(data['user_id'])
        except:
            return jsonify({'message': 'Token is invalid!'}), 401
        return f(current_user, *args, **kwargs)
    return decorated

@app.route('/register', methods=['POST'])
def register():
    data = request.get_json()
    hashed_password = bcrypt.hashpw(data['password'].encode('utf-8'), bcrypt.gensalt())
    new_user = User(username=data['username'], password_hash=hashed_password.decode('utf-8'))
    db.session.add(new_user)
    db.session.commit()
    return jsonify({'message': 'New user created!'}), 201

@app.route('/login', methods=['POST'])
def login():
    data = request.get_json()
    user = User.query.filter_by(username=data['username']).first()
    if not user or not bcrypt.checkpw(data['password'].encode('utf-8'), user.password_hash.encode('utf-8')):
        return jsonify({'message': 'Login failed!'}), 401
    token = jwt.encode({'user_id': user.id, 'exp': datetime.datetime.utcnow() + datetime.timedelta(hours=24)}, app.config['SECRET_KEY'])
    return jsonify({
        'token': token,
        'message': 'Authentication successful!',
        'username': user.username
    }) 

@app.route('/devices/register', methods=['POST'])
@token_required
def register_device(current_user):
    data = request.get_json()
    device = Device.query.filter_by(device_id=data['device_id'], user_id=current_user.id).first()
    if not device:
        new_device = Device(device_id=data['device_id'], user_id=current_user.id)
        db.session.add(new_device)
        db.session.commit()
        return jsonify({'message': 'Device registered!'}), 201
    return jsonify({'message': 'Device already registered.'}), 200

@app.route('/files/get-key', methods=['POST'])
@token_required
def get_key(current_user):
    data = request.get_json()
    file_key = FileKey.query.filter_by(file_identifier=data['file_identifier']).first()
    
    if not file_key:
        return jsonify({'message': 'File not found!'}), 404
        
    device = Device.query.filter_by(device_id=data['device_id'], user_id=current_user.id).first()
    
    if not device or file_key.device_id != device.id:
        return jsonify({'message': 'Unauthorized device!'}), 403
        
    return jsonify({'aes_key': file_key.encrypted_key})

@app.route('/files/initiate-upload', methods=['POST'])
@token_required
def initiate_upload(current_user):
    data = request.get_json()
    file_key = FileKey.query.filter_by(file_identifier=data['file_identifier']).first()
    print(file_key)
    if not file_key:
        print(data['file_identifier'])
        return jsonify({'message': 'File not found!'}), 404
        
    device = Device.query.filter_by(device_id=data['device_id'], user_id=current_user.id).first()
    
    if not device or file_key.device_id != device.id:
        return jsonify({'message': 'Unauthorized device!'}), 403
    return jsonify({'aes_key': file_key.encrypted_key})

@app.route('/files/initiate-uploads', methods=['POST'])
@token_required
def initiate_uploads(current_user):
    print(data['file_identifier'])
    device = Device.query.filter_by(device_id=data['device_id'], user_id=current_user.id).first()
    if not device:
        return jsonify({'message': 'Device not registered for this user!'}), 403
    
    aes_key = os.urandom(32).hex()
    
    new_file_key = FileKey(
        file_identifier=data['file_identifier'],
        encrypted_key=aes_key, # In a real app, this would be encrypted
        user_id=current_user.id,
        device_id=device.id
    )
    print(new_file_key.file_identifier)
    db.session.add(new_file_key)
    db.session.commit()

    return jsonify({'file_identifier': new_file_key.file_identifier, 'aes_key': aes_key})

@app.route('/files/share', methods=['POST'])
@token_required
def share_file(current_user):
    """Upload an encrypted file to be shared with other users"""
    data = request.get_json()
    
    try:
        # Create a unique identifier for the shared file
        shared_file_id = str(uuid.uuid4())
        
        new_shared_file = SharedFile(
            file_identifier=shared_file_id,
            original_filename=data['filename'],
            display_filename=data['filename'],  # Initially same as original
            file_size=data.get('file_size', 0),
            encrypted_content=data['encrypted_content'],
            encrypted_key=data['encrypted_key'],
            uploader_id=current_user.id
        )
        
        db.session.add(new_shared_file)
        db.session.commit()
        
        return jsonify({
            'message': 'File shared successfully!',
            'shared_file_id': shared_file_id
        }), 201
        
    except Exception as e:
        db.session.rollback()
        return jsonify({'message': f'Failed to share file: {str(e)}'}), 500

@app.route('/files/search', methods=['GET'])
@token_required
def search_shared_files(current_user):
    """Search for shared files by filename"""
    search_query = request.args.get('q', '').strip()
    page = request.args.get('page', 1, type=int)
    per_page = request.args.get('per_page', 20, type=int)
    
    try:
        query = SharedFile.query.filter(SharedFile.is_active == True)
        
        if search_query:
            query = query.filter(
                SharedFile.display_filename.ilike(f'%{search_query}%')
            )
        
        # Exclude files uploaded by the current user
        query = query.filter(SharedFile.uploader_id != current_user.id)
        
        # Order by upload date (newest first)
        query = query.order_by(SharedFile.upload_date.desc())
        
        # Paginate results
        paginated_files = query.paginate(
            page=page, per_page=per_page, error_out=False
        )
        
        files_data = []
        for file in paginated_files.items:
            files_data.append({
                'id': file.file_identifier,
                'filename': file.display_filename,
                'original_filename': file.original_filename,
                'size': file.file_size,
                'uploader': file.uploader.username,
                'upload_date': file.upload_date.isoformat(),
                'download_count': file.download_count,
                'last_renamed': file.last_renamed.isoformat() if file.last_renamed else None
            })
        
        return jsonify({
            'files': files_data,
            'total': paginated_files.total,
            'pages': paginated_files.pages,
            'current_page': page,
            'has_next': paginated_files.has_next,
            'has_prev': paginated_files.has_prev
        })
        
    except Exception as e:
        return jsonify({'message': f'Search failed: {str(e)}'}), 500

@app.route('/files/download/<file_id>', methods=['GET'])
@token_required
def download_shared_file(current_user, file_id):
    """Download a shared encrypted file"""
    try:
        shared_file = SharedFile.query.filter_by(
            file_identifier=file_id, 
            is_active=True
        ).first()
        
        if not shared_file:
            return jsonify({'message': 'File not found!'}), 404
        
        # Prevent users from downloading their own files
        if shared_file.uploader_id == current_user.id:
            return jsonify({'message': 'Cannot download your own shared file!'}), 403
        
        # Increment download count
        shared_file.download_count += 1
        
        # Track the download for potential cleanup notifications
        existing_download = FileDownload.query.filter_by(
            shared_file_id=shared_file.id,
            downloader_id=current_user.id
        ).first()
        
        if not existing_download:
            new_download = FileDownload(
                shared_file_id=shared_file.id,
                downloader_id=current_user.id
            )
            db.session.add(new_download)
        
        db.session.commit()
        
        return jsonify({
            'filename': shared_file.display_filename,
            'original_filename': shared_file.original_filename,
            'encrypted_content': shared_file.encrypted_content,
            'encrypted_key': shared_file.encrypted_key,
            'file_size': shared_file.file_size,
            'file_id': shared_file.file_identifier
        })
        
    except Exception as e:
        return jsonify({'message': f'Download failed: {str(e)}'}), 500

@app.route('/files/my-shared', methods=['GET'])
@token_required
def get_my_shared_files(current_user):
    """Get files shared by the current user"""
    try:
        shared_files = SharedFile.query.filter_by(
            uploader_id=current_user.id,
            is_active=True
        ).order_by(SharedFile.upload_date.desc()).all()
        
        files_data = []
        for file in shared_files:
            files_data.append({
                'id': file.file_identifier,
                'filename': file.display_filename,
                'original_filename': file.original_filename,
                'size': file.file_size,
                'upload_date': file.upload_date.isoformat(),
                'download_count': file.download_count,
                'last_renamed': file.last_renamed.isoformat() if file.last_renamed else None
            })
        
        return jsonify({'files': files_data})
        
    except Exception as e:
        return jsonify({'message': f'Failed to get shared files: {str(e)}'}), 500

@app.route('/files/remove-shared/<file_id>', methods=['DELETE'])
@token_required
def remove_shared_file(current_user, file_id):
    """Remove a shared file (only by the uploader) and notify downloaders"""
    try:
        shared_file = SharedFile.query.filter_by(
            file_identifier=file_id,
            uploader_id=current_user.id,
            is_active=True
        ).first()
        
        if not shared_file:
            return jsonify({'message': 'File not found or not authorized!'}), 404
        
        # Create notifications for all users who downloaded this file
        downloads = FileDownload.query.filter_by(shared_file_id=shared_file.id).all()
        
        for download in downloads:
            # Check if notification already exists
            existing_notification = DeletionNotification.query.filter_by(
                user_id=download.downloader_id,
                shared_file_id=shared_file.id
            ).first()
            
            if not existing_notification:
                notification = DeletionNotification(
                    user_id=download.downloader_id,
                    shared_file_id=shared_file.id,
                    original_filename=shared_file.original_filename,
                    uploader_username=current_user.username
                )
                db.session.add(notification)
        
        # Mark file as deleted
        shared_file.is_active = False
        shared_file.deleted_date = datetime.datetime.utcnow()
        
        db.session.commit()
        
        affected_users = len(downloads)
        
        return jsonify({
            'message': 'File removed from sharing successfully!',
            'affected_users': affected_users,
            'notifications_sent': affected_users
        })
        
    except Exception as e:
        db.session.rollback()
        return jsonify({'message': f'Failed to remove shared file: {str(e)}'}), 500

@app.route('/notifications', methods=['GET'])
@token_required
def get_notifications(current_user):
    """Get deletion notifications for the current user"""
    try:
        notifications = DeletionNotification.query.filter_by(
            user_id=current_user.id,
            is_read=False
        ).order_by(DeletionNotification.notification_date.desc()).all()
        
        notifications_data = []
        for notification in notifications:
            notifications_data.append({
                'id': notification.id,
                'filename': notification.original_filename,
                'uploader': notification.uploader_username,
                'date': notification.notification_date.isoformat(),
                'file_id': notification.shared_file_id
            })
        
        return jsonify({
            'notifications': notifications_data,
            'count': len(notifications_data)
        })
        
    except Exception as e:
        return jsonify({'message': f'Failed to get notifications: {str(e)}'}), 500

@app.route('/notifications/<int:notification_id>/mark-read', methods=['POST'])
@token_required
def mark_notification_read(current_user, notification_id):
    """Mark a notification as read"""
    try:
        notification = DeletionNotification.query.filter_by(
            id=notification_id,
            user_id=current_user.id
        ).first()
        
        if not notification:
            return jsonify({'message': 'Notification not found!'}), 404
        
        notification.is_read = True
        db.session.commit()
        
        return jsonify({'message': 'Notification marked as read'})
        
    except Exception as e:
        return jsonify({'message': f'Failed to mark notification as read: {str(e)}'}), 500

@app.route('/notifications/<int:notification_id>/cleanup-confirmed', methods=['POST'])
@token_required
def confirm_file_cleanup(current_user, notification_id):
    """Confirm that user has cleaned up their local file"""
    try:
        notification = DeletionNotification.query.filter_by(
            id=notification_id,
            user_id=current_user.id
        ).first()
        
        if not notification:
            return jsonify({'message': 'Notification not found!'}), 404
        
        notification.local_file_cleaned = True
        notification.is_read = True
        db.session.commit()
        
        return jsonify({'message': 'File cleanup confirmed'})
        
    except Exception as e:
        return jsonify({'message': f'Failed to confirm cleanup: {str(e)}'}), 500

@app.route('/files/delete-local/<file_identifier>', methods=['DELETE'])
@token_required
def delete_local_file(current_user, file_identifier):
    """Delete a local encrypted file and its key"""
    try:
        file_key = FileKey.query.filter_by(
            file_identifier=file_identifier,
            user_id=current_user.id
        ).first()
        
        if not file_key:
            return jsonify({'message': 'File not found or not authorized!'}), 404
        
        # Delete the file key record (this makes the encrypted file unrecoverable)
        db.session.delete(file_key)
        db.session.commit()
        
        return jsonify({
            'message': 'File key deleted successfully. The encrypted file is now unrecoverable.',
            'file_identifier': file_identifier
        })
        
    except Exception as e:
        db.session.rollback()
        return jsonify({'message': f'Failed to delete file: {str(e)}'}), 500

@app.route('/files/rename-shared/<file_id>', methods=['PUT'])
@token_required
def rename_shared_file(current_user, file_id):
    """Rename a shared file's display name (only by the uploader)"""
    try:
        data = request.get_json()
        new_display_name = data.get('display_filename', '').strip()
        
        if not new_display_name:
            return jsonify({'message': 'Display filename cannot be empty'}), 400
        
        # Basic validation for filename
        if len(new_display_name) > 255:
            return jsonify({'message': 'Filename too long (max 255 characters)'}), 400
        
        # Check for potentially harmful characters
        forbidden_chars = ['/', '\\', ':', '*', '?', '"', '<', '>', '|']
        if any(char in new_display_name for char in forbidden_chars):
            return jsonify({'message': 'Filename contains forbidden characters'}), 400
        
        shared_file = SharedFile.query.filter_by(
            file_identifier=file_id,
            uploader_id=current_user.id,
            is_active=True
        ).first()
        
        if not shared_file:
            return jsonify({'message': 'File not found or not authorized!'}), 404
        
        old_name = shared_file.display_filename
        shared_file.display_filename = new_display_name
        shared_file.last_renamed = datetime.datetime.utcnow()
        
        db.session.commit()
        
        return jsonify({
            'message': 'File renamed successfully!',
            'old_name': old_name,
            'new_name': new_display_name,
            'file_id': file_id
        })
        
    except Exception as e:
        db.session.rollback()
        return jsonify({'message': f'Failed to rename file: {str(e)}'}), 500


if __name__ == '__main__':
    with app.app_context():
        db.create_all()
    app.run(host='0.0.0.0', port=5000, debug=True)