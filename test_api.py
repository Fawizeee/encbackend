#!/usr/bin/env python3
"""
Comprehensive API test script for the AES Encryption application.
Tests all endpoints from user registration to encrypted file download.
"""

import requests
import json
import base64
import os
import time
from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes
from Crypto.Util.Padding import pad, unpad

# Configuration
BASE_URL = "http://10.116.109.254:5000"
TEST_USERNAME_1 = "testuser1"
TEST_USERNAME_2 = "testuser2"
TEST_PASSWORD = "testpass123"
TEST_DEVICE_ID_1 = "test-device-001"
TEST_DEVICE_ID_2 = "test-device-002"

class APITester:
    def __init__(self):
        self.session = requests.Session()
        self.tokens = {}
        self.test_results = []
        
    def log_test(self, test_name, success, message="", response=None):
        """Log test results"""
        status = "✅ PASS" if success else "❌ FAIL"
        print(f"{status}: {test_name}")
        if message:
            print(f"   {message}")
        if response and not success:
            print(f"   Response: {response.status_code} - {response.text}")
        print()
        
        self.test_results.append({
            "test": test_name,
            "success": success,
            "message": message
        })
    
    def encrypt_data(self, data, key):
        """Encrypt data using AES"""
        cipher = AES.new(key, AES.MODE_CBC)
        padded_data = pad(data.encode('utf-8'), AES.block_size)
        encrypted_data = cipher.encrypt(padded_data)
        return base64.b64encode(cipher.iv + encrypted_data).decode('utf-8')
    
    def decrypt_data(self, encrypted_data, key):
        """Decrypt data using AES"""
        encrypted_bytes = base64.b64decode(encrypted_data)
        iv = encrypted_bytes[:16]
        encrypted_content = encrypted_bytes[16:]
        cipher = AES.new(key, AES.MODE_CBC, iv)
        decrypted_data = unpad(cipher.decrypt(encrypted_content), AES.block_size)
        return decrypted_data.decode('utf-8')
    
    def test_user_registration(self):
        """Test user registration endpoint"""
        # Test User 1
        response = self.session.post(f"{BASE_URL}/register", json={
            "username": TEST_USERNAME_1,
            "password": TEST_PASSWORD
        })
        
        if response.status_code == 201:
            self.log_test("User 1 Registration", True, f"User {TEST_USERNAME_1} registered successfully")
        else:
            self.log_test("User 1 Registration", False, "Failed to register user 1", response)
            return False
        
        # Test User 2
        response = self.session.post(f"{BASE_URL}/register", json={
            "username": TEST_USERNAME_2,
            "password": TEST_PASSWORD
        })
        
        if response.status_code == 201:
            self.log_test("User 2 Registration", True, f"User {TEST_USERNAME_2} registered successfully")
            return True
        else:
            self.log_test("User 2 Registration", False, "Failed to register user 2", response)
            return False
    
    def test_user_login(self):
        """Test user login endpoint"""
        # Login User 1
        response = self.session.post(f"{BASE_URL}/login", json={
            "username": TEST_USERNAME_1,
            "password": TEST_PASSWORD
        })
        
        if response.status_code == 200:
            data = response.json()
            self.tokens[TEST_USERNAME_1] = data['token']
            self.log_test("User 1 Login", True, f"User {TEST_USERNAME_1} logged in successfully")
        else:
            self.log_test("User 1 Login", False, "Failed to login user 1", response)
            return False
        
        # Login User 2
        response = self.session.post(f"{BASE_URL}/login", json={
            "username": TEST_USERNAME_2,
            "password": TEST_PASSWORD
        })
        
        if response.status_code == 200:
            data = response.json()
            self.tokens[TEST_USERNAME_2] = data['token']
            self.log_test("User 2 Login", True, f"User {TEST_USERNAME_2} logged in successfully")
            return True
        else:
            self.log_test("User 2 Login", False, "Failed to login user 2", response)
            return False
    
    def test_device_registration(self):
        """Test device registration endpoint"""
        # Register device for User 1
        headers = {"x-access-token": self.tokens[TEST_USERNAME_1]}
        response = self.session.post(f"{BASE_URL}/devices/register", 
                                   json={"device_id": TEST_DEVICE_ID_1},
                                   headers=headers)
        
        if response.status_code in [200, 201]:
            self.log_test("Device Registration User 1", True, f"Device {TEST_DEVICE_ID_1} registered")
        else:
            self.log_test("Device Registration User 1", False, "Failed to register device for user 1", response)
            return False
        
        # Register device for User 2
        headers = {"x-access-token": self.tokens[TEST_USERNAME_2]}
        response = self.session.post(f"{BASE_URL}/devices/register", 
                                   json={"device_id": TEST_DEVICE_ID_2},
                                   headers=headers)
        
        if response.status_code in [200, 201]:
            self.log_test("Device Registration User 2", True, f"Device {TEST_DEVICE_ID_2} registered")
            return True
        else:
            self.log_test("Device Registration User 2", False, "Failed to register device for user 2", response)
            return False
    
    def test_file_upload_initiation(self):
        """Test file upload initiation endpoint"""
        headers = {"x-access-token": self.tokens[TEST_USERNAME_1]}
        file_identifier = f"test-file-{int(time.time())}"
        
        response = self.session.post(f"{BASE_URL}/files/initiate-uploads", 
                                   json={
                                       "file_identifier": file_identifier,
                                       "device_id": TEST_DEVICE_ID_1
                                   },
                                   headers=headers)
        
        if response.status_code == 200:
            data = response.json()
            self.test_file_identifier = data['file_identifier']
            self.test_aes_key = data['aes_key']
            self.log_test("File Upload Initiation", True, f"File upload initiated: {file_identifier}")
            return True
        else:
            self.log_test("File Upload Initiation", False, "Failed to initiate file upload", response)
            return False
    
    def test_file_sharing(self):
        """Test file sharing endpoint (the one that was giving 500 error)"""
        headers = {"x-access-token": self.tokens[TEST_USERNAME_1]}
        
        # Create test file content
        test_content = "This is a test file for sharing functionality!"
        aes_key = bytes.fromhex(self.test_aes_key)
        encrypted_content = self.encrypt_data(test_content, aes_key)
        
        response = self.session.post(f"{BASE_URL}/files/share", 
                                   json={
                                       "filename": "test_shared_file.txt",
                                       "file_size": len(test_content),
                                       "encrypted_content": encrypted_content,
                                       "encrypted_key": self.test_aes_key
                                   },
                                   headers=headers)
        
        if response.status_code == 201:
            data = response.json()
            self.shared_file_id = data['shared_file_id']
            self.log_test("File Sharing", True, f"File shared successfully: {self.shared_file_id}")
            return True
        else:
            self.log_test("File Sharing", False, "Failed to share file (500 error was here!)", response)
            return False
    
    def test_shared_files_search(self):
        """Test shared files search endpoint"""
        headers = {"x-access-token": self.tokens[TEST_USERNAME_2]}
        
        response = self.session.get(f"{BASE_URL}/files/search?q=test", headers=headers)
        
        if response.status_code == 200:
            data = response.json()
            files_found = len(data['files'])
            self.log_test("Shared Files Search", True, f"Found {files_found} shared files")
            return True
        else:
            self.log_test("Shared Files Search", False, "Failed to search shared files", response)
            return False
    
    def test_file_download(self):
        """Test file download endpoint"""
        headers = {"x-access-token": self.tokens[TEST_USERNAME_2]}
        
        response = self.session.get(f"{BASE_URL}/files/download/{self.shared_file_id}", 
                                  headers=headers)
        
        if response.status_code == 200:
            data = response.json()
            # Test decryption
            try:
                aes_key = bytes.fromhex(data['encrypted_key'])
                decrypted_content = self.decrypt_data(data['encrypted_content'], aes_key)
                expected_content = "This is a test file for sharing functionality!"
                
                if decrypted_content == expected_content:
                    self.log_test("File Download & Decryption", True, "File downloaded and decrypted successfully")
                    return True
                else:
                    self.log_test("File Download & Decryption", False, "Decryption failed - content mismatch")
                    return False
            except Exception as e:
                self.log_test("File Download & Decryption", False, f"Decryption error: {str(e)}")
                return False
        else:
            self.log_test("File Download", False, "Failed to download file", response)
            return False
    
    def test_my_shared_files(self):
        """Test getting user's shared files"""
        headers = {"x-access-token": self.tokens[TEST_USERNAME_1]}
        
        response = self.session.get(f"{BASE_URL}/files/my-shared", headers=headers)
        
        if response.status_code == 200:
            data = response.json()
            files_count = len(data['files'])
            self.log_test("My Shared Files", True, f"Retrieved {files_count} shared files")
            return True
        else:
            self.log_test("My Shared Files", False, "Failed to get my shared files", response)
            return False
    
    def test_file_rename(self):
        """Test file rename endpoint"""
        headers = {"x-access-token": self.tokens[TEST_USERNAME_1]}
        
        response = self.session.put(f"{BASE_URL}/files/rename-shared/{self.shared_file_id}", 
                                  json={"display_filename": "renamed_test_file.txt"},
                                  headers=headers)
        
        if response.status_code == 200:
            self.log_test("File Rename", True, "File renamed successfully")
            return True
        else:
            self.log_test("File Rename", False, "Failed to rename file", response)
            return False
    
    def test_notifications(self):
        """Test notifications endpoint"""
        headers = {"x-access-token": self.tokens[TEST_USERNAME_2]}
        
        response = self.session.get(f"{BASE_URL}/notifications", headers=headers)
        
        if response.status_code == 200:
            data = response.json()
            notifications_count = data['count']
            self.log_test("Notifications", True, f"Retrieved {notifications_count} notifications")
            return True
        else:
            self.log_test("Notifications", False, "Failed to get notifications", response)
            return False
    
    def test_file_removal(self):
        """Test file removal endpoint"""
        headers = {"x-access-token": self.tokens[TEST_USERNAME_1]}
        
        response = self.session.delete(f"{BASE_URL}/files/remove-shared/{self.shared_file_id}", 
                                     headers=headers)
        
        if response.status_code == 200:
            data = response.json()
            affected_users = data.get('affected_users', 0)
            self.log_test("File Removal", True, f"File removed, {affected_users} users affected")
            return True
        else:
            self.log_test("File Removal", False, "Failed to remove file", response)
            return False
    
    def run_all_tests(self):
        """Run all API tests in sequence"""
        print("🚀 Starting Comprehensive API Tests")
        print("=" * 50)
        
        tests = [
            ("User Registration", self.test_user_registration),
            ("User Login", self.test_user_login),
            ("Device Registration", self.test_device_registration),
            ("File Upload Initiation", self.test_file_upload_initiation),
            ("File Sharing (Previously 500 Error)", self.test_file_sharing),
            ("Shared Files Search", self.test_shared_files_search),
            ("File Download & Decryption", self.test_file_download),
            ("My Shared Files", self.test_my_shared_files),
            ("File Rename", self.test_file_rename),
            ("Notifications", self.test_notifications),
            ("File Removal", self.test_file_removal),
        ]
        
        passed = 0
        failed = 0
        
        for test_name, test_func in tests:
            print(f"🧪 Running: {test_name}")
            try:
                success = test_func()
                if success:
                    passed += 1
                else:
                    failed += 1
            except Exception as e:
                self.log_test(test_name, False, f"Exception: {str(e)}")
                failed += 1
        
        print("=" * 50)
        print("📊 TEST SUMMARY")
        print(f"✅ Passed: {passed}")
        print(f"❌ Failed: {failed}")
        print(f"📈 Success Rate: {(passed/(passed+failed)*100):.1f}%")
        
        if failed == 0:
            print("\n🎉 All tests passed! The 500 error on /files/share has been fixed!")
        else:
            print(f"\n⚠️  {failed} test(s) failed. Please check the errors above.")
        
        return failed == 0

if __name__ == "__main__":
    tester = APITester()
    success = tester.run_all_tests()
    exit(0 if success else 1)
