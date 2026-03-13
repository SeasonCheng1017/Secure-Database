DROP DATABASE IF EXISTS `computing_u`;
CREATE DATABASE `computing_u` /*!40100 DEFAULT CHARACTER SET utf8mb4 */ /*!80016 DEFAULT ENCRYPTION='N' */;
USE `computing_u`;

-- Encryption keys are stored in external files on the hard drive, NOT in the database
-- Key file paths (Linux paths for Docker container)
-- /var/lib/mysql-files/keys/guardian_key.txt
-- /var/lib/mysql-files/keys/student_key.txt
-- /var/lib/mysql-files/keys/staff_key.txt
-- /var/lib/mysql-files/keys/aro_key.txt
-- /var/lib/mysql-files/keys/dro_key.txt
-- Important: Create the /var/lib/mysql-files/keys/ directory and place all key files there before running this script

DELIMITER //

-- Helper function to read key from file, removes newlines and trims whitespace
CREATE FUNCTION read_key_from_file(key_file_path VARCHAR(500)) 
RETURNS VARCHAR(500) DETERMINISTIC
SQL SECURITY DEFINER
READS SQL DATA
BEGIN
    DECLARE key_content LONGTEXT;
    DECLARE cleaned_key VARCHAR(500);
    
    -- Requires FILE privilege, secure_file_priv set, and file must be readable by MySQL server
    SET key_content = LOAD_FILE(key_file_path);
    
    IF key_content IS NULL THEN
        RETURN NULL;
    END IF;
    
    -- Remove newlines (CHAR(10)), carriage returns (CHAR(13)), tabs (CHAR(9)), and trim whitespace
    SET cleaned_key = TRIM(
        REPLACE(
            REPLACE(
                REPLACE(key_content, CHAR(10), ''),
                CHAR(13), ''
            ),
            CHAR(9), ''
        )
    );
    
    RETURN cleaned_key;
END//

-- Encryption function for guardian data (uses guardian_key)
-- Returns VARCHAR with base64-encoded ciphertext prefixed with 'ENC1:'
CREATE FUNCTION encrypt_guardian_data(plain_text VARCHAR(2000)) 
RETURNS VARCHAR(3000) DETERMINISTIC
SQL SECURITY DEFINER
READS SQL DATA
BEGIN
    DECLARE encrypted_value VARBINARY(2000);
    DECLARE secret_key VARCHAR(500);
    DECLARE base64_ciphertext VARCHAR(3000);
    
    -- Read key from external file
    SET secret_key = read_key_from_file('/var/lib/mysql-files/keys/guardian_key.txt');
    
    IF plain_text IS NULL OR secret_key IS NULL OR LENGTH(secret_key) = 0 THEN
        RETURN NULL;
    ELSE
        SET encrypted_value = AES_ENCRYPT(plain_text, secret_key);
        SET base64_ciphertext = TO_BASE64(encrypted_value);
        RETURN CONCAT('ENC1:', base64_ciphertext);
    END IF;
END//

-- Decryption function for guardian data
-- Accepts VARCHAR with 'ENC1:' prefix and base64-encoded ciphertext
CREATE FUNCTION decrypt_guardian_data(encrypted_value VARCHAR(3000)) 
RETURNS VARCHAR(2000) DETERMINISTIC
SQL SECURITY DEFINER
READS SQL DATA
BEGIN
    DECLARE decrypted_text VARCHAR(2000);
    DECLARE secret_key VARCHAR(500);
    DECLARE base64_part VARCHAR(3000);
    DECLARE binary_ciphertext VARBINARY(2000);
    
    SET secret_key = read_key_from_file('/var/lib/mysql-files/keys/guardian_key.txt');
    
    IF encrypted_value IS NULL OR secret_key IS NULL OR LENGTH(secret_key) = 0 THEN
        RETURN NULL;
    ELSE
        IF LEFT(encrypted_value, 5) = 'ENC1:' THEN
            SET base64_part = SUBSTRING(encrypted_value, 6);
            SET binary_ciphertext = FROM_BASE64(base64_part);
            SET decrypted_text = CAST(AES_DECRYPT(binary_ciphertext, secret_key) AS CHAR);
        ELSE
            SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'Invalid encrypted value format: missing ENC1: prefix';
        END IF;
        RETURN decrypted_text;
    END IF;
END//

-- Encryption function for student data (uses student_key)
-- Returns VARCHAR with base64-encoded ciphertext prefixed with 'ENC1:'
CREATE FUNCTION encrypt_student_data(plain_text VARCHAR(2000)) 
RETURNS VARCHAR(3000) DETERMINISTIC
SQL SECURITY DEFINER
READS SQL DATA
BEGIN
    DECLARE encrypted_value VARBINARY(2000);
    DECLARE secret_key VARCHAR(500);
    DECLARE base64_ciphertext VARCHAR(3000);
    
    SET secret_key = read_key_from_file('/var/lib/mysql-files/keys/student_key.txt');
    
    IF plain_text IS NULL OR secret_key IS NULL OR LENGTH(secret_key) = 0 THEN
        RETURN NULL;
    ELSE
        SET encrypted_value = AES_ENCRYPT(plain_text, secret_key);
        SET base64_ciphertext = TO_BASE64(encrypted_value);
        RETURN CONCAT('ENC1:', base64_ciphertext);
    END IF;
END//

-- Decryption function for student data
-- Accepts VARCHAR with 'ENC1:' prefix and base64-encoded ciphertext
CREATE FUNCTION decrypt_student_data(encrypted_value VARCHAR(3000)) 
RETURNS VARCHAR(2000) DETERMINISTIC
SQL SECURITY DEFINER
READS SQL DATA
BEGIN
    DECLARE decrypted_text VARCHAR(2000);
    DECLARE secret_key VARCHAR(500);
    DECLARE base64_part VARCHAR(3000);
    DECLARE binary_ciphertext VARBINARY(2000);
    
    SET secret_key = read_key_from_file('/var/lib/mysql-files/keys/student_key.txt');
    
    IF encrypted_value IS NULL OR secret_key IS NULL OR LENGTH(secret_key) = 0 THEN
        RETURN NULL;
    ELSE
        IF LEFT(encrypted_value, 5) = 'ENC1:' THEN
            SET base64_part = SUBSTRING(encrypted_value, 6);
            SET binary_ciphertext = FROM_BASE64(base64_part);
            SET decrypted_text = CAST(AES_DECRYPT(binary_ciphertext, secret_key) AS CHAR);
        ELSE
            SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'Invalid encrypted value format: missing ENC1: prefix';
        END IF;
        RETURN decrypted_text;
    END IF;
END//

-- Encryption function for staff data (uses staff_key)
-- Returns VARCHAR with base64-encoded ciphertext prefixed with 'ENC1:'
CREATE FUNCTION encrypt_staff_data(plain_text VARCHAR(2000)) 
RETURNS VARCHAR(3000) DETERMINISTIC
SQL SECURITY DEFINER
READS SQL DATA
BEGIN
    DECLARE encrypted_value VARBINARY(2000);
    DECLARE secret_key VARCHAR(500);
    DECLARE base64_ciphertext VARCHAR(3000);
    
    SET secret_key = read_key_from_file('/var/lib/mysql-files/keys/staff_key.txt');
    
    IF plain_text IS NULL OR secret_key IS NULL OR LENGTH(secret_key) = 0 THEN
        RETURN NULL;
    ELSE
        SET encrypted_value = AES_ENCRYPT(plain_text, secret_key);
        SET base64_ciphertext = TO_BASE64(encrypted_value);
        RETURN CONCAT('ENC1:', base64_ciphertext);
    END IF;
END//

-- Decryption function for staff data
-- Accepts VARCHAR with 'ENC1:' prefix and base64-encoded ciphertext
CREATE FUNCTION decrypt_staff_data(encrypted_value VARCHAR(3000)) 
RETURNS VARCHAR(2000) DETERMINISTIC
SQL SECURITY DEFINER
READS SQL DATA
BEGIN
    DECLARE decrypted_text VARCHAR(2000);
    DECLARE secret_key VARCHAR(500);
    DECLARE base64_part VARCHAR(3000);
    DECLARE binary_ciphertext VARBINARY(2000);
    
    SET secret_key = read_key_from_file('/var/lib/mysql-files/keys/staff_key.txt');
    
    IF encrypted_value IS NULL OR secret_key IS NULL OR LENGTH(secret_key) = 0 THEN
        RETURN NULL;
    ELSE
        IF LEFT(encrypted_value, 5) = 'ENC1:' THEN
            SET base64_part = SUBSTRING(encrypted_value, 6);
            SET binary_ciphertext = FROM_BASE64(base64_part);
            SET decrypted_text = CAST(AES_DECRYPT(binary_ciphertext, secret_key) AS CHAR);
        ELSE
            SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'Invalid encrypted value format: missing ENC1: prefix';
        END IF;
        RETURN decrypted_text;
    END IF;
END//

-- Encryption function for grade data (uses aro_key - ARO manages grades)
-- Returns VARCHAR with base64-encoded ciphertext prefixed with 'ENC1:'
CREATE FUNCTION encrypt_grade_data(plain_text VARCHAR(2000)) 
RETURNS VARCHAR(3000) DETERMINISTIC
SQL SECURITY DEFINER
READS SQL DATA
BEGIN
    DECLARE encrypted_value VARBINARY(2000);
    DECLARE secret_key VARCHAR(500);
    DECLARE base64_ciphertext VARCHAR(3000);
    
    SET secret_key = read_key_from_file('/var/lib/mysql-files/keys/aro_key.txt');
    
    IF plain_text IS NULL OR secret_key IS NULL OR LENGTH(secret_key) = 0 THEN
        RETURN NULL;
    ELSE
        SET encrypted_value = AES_ENCRYPT(plain_text, secret_key);
        SET base64_ciphertext = TO_BASE64(encrypted_value);
        RETURN CONCAT('ENC1:', base64_ciphertext);
    END IF;
END//

-- Decryption function for grade data
-- Accepts VARCHAR with 'ENC1:' prefix and base64-encoded ciphertext
CREATE FUNCTION decrypt_grade_data(encrypted_value VARCHAR(3000)) 
RETURNS VARCHAR(2000) DETERMINISTIC
SQL SECURITY DEFINER
READS SQL DATA
BEGIN
    DECLARE decrypted_text VARCHAR(2000);
    DECLARE secret_key VARCHAR(500);
    DECLARE base64_part VARCHAR(3000);
    DECLARE binary_ciphertext VARBINARY(2000);
    
    SET secret_key = read_key_from_file('/var/lib/mysql-files/keys/aro_key.txt');
    
    IF encrypted_value IS NULL OR secret_key IS NULL OR LENGTH(secret_key) = 0 THEN
        RETURN NULL;
    ELSE
        IF LEFT(encrypted_value, 5) = 'ENC1:' THEN
            SET base64_part = SUBSTRING(encrypted_value, 6);
            SET binary_ciphertext = FROM_BASE64(base64_part);
            SET decrypted_text = CAST(AES_DECRYPT(binary_ciphertext, secret_key) AS CHAR);
        ELSE
            SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'Invalid encrypted value format: missing ENC1: prefix';
        END IF;
        RETURN decrypted_text;
    END IF;
END//

-- Encryption function for disciplinary record data (uses dro_key - DRO manages disciplinary records)
-- Returns VARCHAR with base64-encoded ciphertext prefixed with 'ENC1:'
CREATE FUNCTION encrypt_disciplinary_data(plain_text VARCHAR(2000)) 
RETURNS VARCHAR(3000) DETERMINISTIC
SQL SECURITY DEFINER
READS SQL DATA
BEGIN
    DECLARE encrypted_value VARBINARY(2000);
    DECLARE secret_key VARCHAR(500);
    DECLARE base64_ciphertext VARCHAR(3000);
    
    SET secret_key = read_key_from_file('/var/lib/mysql-files/keys/dro_key.txt');
    
    IF plain_text IS NULL OR secret_key IS NULL OR LENGTH(secret_key) = 0 THEN
        RETURN NULL;
    ELSE
        SET encrypted_value = AES_ENCRYPT(plain_text, secret_key);
        SET base64_ciphertext = TO_BASE64(encrypted_value);
        RETURN CONCAT('ENC1:', base64_ciphertext);
    END IF;
END//

-- Decryption function for disciplinary record data
-- Accepts VARCHAR with 'ENC1:' prefix and base64-encoded ciphertext
CREATE FUNCTION decrypt_disciplinary_data(encrypted_value VARCHAR(3000)) 
RETURNS VARCHAR(2000) DETERMINISTIC
SQL SECURITY DEFINER
READS SQL DATA
BEGIN
    DECLARE decrypted_text VARCHAR(2000);
    DECLARE secret_key VARCHAR(500);
    DECLARE base64_part VARCHAR(3000);
    DECLARE binary_ciphertext VARBINARY(2000);
    
    SET secret_key = read_key_from_file('/var/lib/mysql-files/keys/dro_key.txt');
    
    IF encrypted_value IS NULL OR secret_key IS NULL OR LENGTH(secret_key) = 0 THEN
        RETURN NULL;
    ELSE
        IF LEFT(encrypted_value, 5) = 'ENC1:' THEN
            SET base64_part = SUBSTRING(encrypted_value, 6);
            SET binary_ciphertext = FROM_BASE64(base64_part);
            SET decrypted_text = CAST(AES_DECRYPT(binary_ciphertext, secret_key) AS CHAR);
        ELSE
            SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'Invalid encrypted value format: missing ENC1: prefix';
        END IF;
        RETURN decrypted_text;
    END IF;
END//

-- Helper function to check if value is encrypted (checks for 'ENC1:' prefix)
CREATE FUNCTION is_encrypted(val VARCHAR(3000)) 
RETURNS TINYINT DETERMINISTIC
READS SQL DATA
BEGIN
    RETURN val IS NOT NULL AND LEFT(val, 5) = 'ENC1:';
END//

DELIMITER ;

Create Table `user` (
    `id` BIGINT PRIMARY KEY NOT NULL COMMENT 'Snowflake ID, generated by system',
    `email` VARCHAR(100) UNIQUE NOT NULL COMMENT 'User''s email for login',
    `password` VARCHAR(255) NOT NULL COMMENT 'Hashed password using 12-round bcrypt',
    `accessLevel` INT NOT NULL DEFAULT -1 COMMENT '0=admin/test account, 10 = staff, 100=student, 1000=guardian, block < 0, <0 = deleted user / blocked user, for block/delete operations: -1 * old_accessLevel',
    `last_name` VARCHAR(50) NOT NULL,
    `first_name` VARCHAR(50) NOT NULL,
    `loginFail` int NOT NULL DEFAULT 0 COMMENT 'Counter for failed login attempts',
    `createdAt` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    `updatedAt` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    CONSTRAINT `chk_email_format` CHECK (`email` REGEXP '^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$'),
    CONSTRAINT `chk_loginFail` CHECK (`loginFail` >= 0)
);

CREATE TABLE `guardian` (
    `id` BIGINT PRIMARY KEY NOT NULL COMMENT 'Snowflake ID, refers to user.id',
    `phone` VARCHAR(259) NOT NULL,
    FOREIGN KEY (id) REFERENCES user(id)
);

CREATE TABLE `student` (
    `id` BIGINT PRIMARY KEY NOT NULL COMMENT 'Snowflake ID, refers to user.id',
    `gender` ENUM('M','F') NOT NULL,
    `identification_number` VARCHAR(259) UNIQUE NOT NULL,
    `address` VARCHAR(259) NOT NULL,
    `phone` VARCHAR(259) NULL COMMENT 'Student may not own contact number',
    `enrollment_year` YEAR NOT NULL COMMENT 'Year of student enrollment (YYYY)',
    `guardian_id` BIGINT NOT NULL COMMENT 'Refers to guardian.id',
    `guardian_relation` VARCHAR(20) NOT NULL,
    FOREIGN KEY (`guardian_id`) REFERENCES `guardian`(`id`),
    FOREIGN KEY (`id`) REFERENCES `user`(`id`),
    CONSTRAINT `chk_enrollment_year` CHECK (enrollment_year BETWEEN 2000 AND 3000)
);

CREATE TABLE `staff` (
    `id` BIGINT PRIMARY KEY NOT NULL COMMENT 'Snowflake ID, refers to user.id',
    `gender` ENUM('M', 'F') NOT NULL,
    `identification_number` VARCHAR(259) UNIQUE NOT NULL,
    `address` VARCHAR(259) NOT NULL,
    `phone` VARCHAR(259) NOT NULL,
    `department` VARCHAR(50) NOT NULL,
    `role` ENUM('ARO', 'DRO') NOT NULL comment 'only ARO and DRO roles',
    FOREIGN KEY (id) REFERENCES user(id)
);

CREATE TABLE `course` (
    `id` BIGINT PRIMARY KEY NOT NULL COMMENT 'Snowflake ID, generated by system',
    `course_name` VARCHAR(100) NOT NULL,
    `status` ENUM ('C', 'D') NOT NULL DEFAULT 'C' COMMENT 'C = Create, D = Delete'
);

CREATE TABLE `grade` (
    `id` BIGINT PRIMARY KEY NOT NULL COMMENT 'Snowflake ID, generated by system',
    `student_id` BIGINT NOT NULL,
    `course_id` BIGINT NOT NULL,
    `term` CHAR(8) NOT NULL COMMENT 'e.g., 202526S1 for 2025-2026 Semester 1',
    `grade` VARCHAR(259) NOT NULL COMMENT 'Letter grade (A, A-, B+, etc.)',
    `comments` VARCHAR(2004) NOT NULL,
    `status` ENUM ('C', 'D') NOT NULL DEFAULT 'C' COMMENT 'C = Create, D = Delete',
    FOREIGN KEY (student_id) REFERENCES student(id),
    FOREIGN KEY (course_id) REFERENCES course(id),
    CONSTRAINT `chk_term_format` CHECK (term REGEXP '^(20[0-9]{4})S[1-2]$')
);

CREATE TABLE disciplinary_record (
    `id` BIGINT PRIMARY KEY NOT NULL COMMENT 'Snowflake ID, generated by system',
    `student_id` BIGINT NOT NULL,
    `date` DATE NOT NULL DEFAULT (CURDATE()),
    `staff_id` BIGINT NOT NULL,
    `descriptions` VARCHAR(2004) NOT NULL COMMENT 'Encrypted case description',
    `status` ENUM ('C', 'D') NOT NULL DEFAULT 'C' COMMENT 'C = Create, D = Delete',
    `created_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (student_id) REFERENCES student(id),
    FOREIGN KEY (staff_id) REFERENCES staff(id),
    CONSTRAINT `chk_date_not_future` CHECK (`date` <= DATE(`created_at`))
);

-- Triggers for Automatic Encryption

-- Guardian Triggers
DELIMITER //
CREATE TRIGGER guardian_bi_encrypt 
BEFORE INSERT ON guardian 
FOR EACH ROW 
BEGIN
    DECLARE encrypted_phone VARCHAR(3000);
    IF NEW.phone IS NOT NULL AND NOT is_encrypted(NEW.phone) THEN
        SET encrypted_phone = encrypt_guardian_data(NEW.phone);
        IF CHAR_LENGTH(encrypted_phone) > 259 THEN
            SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'Encrypted phone exceeds column length (259)';
        END IF;
        SET NEW.phone = encrypted_phone;
    END IF;
END//

CREATE TRIGGER guardian_bu_encrypt 
BEFORE UPDATE ON guardian 
FOR EACH ROW 
BEGIN
    DECLARE encrypted_phone VARCHAR(3000);
    IF NEW.phone IS NOT NULL AND NOT is_encrypted(NEW.phone) THEN
        SET encrypted_phone = encrypt_guardian_data(NEW.phone);
        IF CHAR_LENGTH(encrypted_phone) > 259 THEN
            SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'Encrypted phone exceeds column length (259)';
        END IF;
        SET NEW.phone = encrypted_phone;
    END IF;
END//
DELIMITER ;

-- Student Triggers
DELIMITER //
CREATE TRIGGER student_bi_encrypt 
BEFORE INSERT ON student 
FOR EACH ROW 
BEGIN
    DECLARE encrypted_val VARCHAR(3000);
    IF NEW.identification_number IS NOT NULL AND NOT is_encrypted(NEW.identification_number) THEN
        SET encrypted_val = encrypt_student_data(NEW.identification_number);
        IF CHAR_LENGTH(encrypted_val) > 259 THEN
            SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'Encrypted identification_number exceeds column length (259)';
        END IF;
        SET NEW.identification_number = encrypted_val;
    END IF;
    IF NEW.address IS NOT NULL AND NOT is_encrypted(NEW.address) THEN
        SET encrypted_val = encrypt_student_data(NEW.address);
        IF CHAR_LENGTH(encrypted_val) > 259 THEN
            SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'Encrypted address exceeds column length (259)';
        END IF;
        SET NEW.address = encrypted_val;
    END IF;
    IF NEW.phone IS NOT NULL AND NOT is_encrypted(NEW.phone) THEN
        SET encrypted_val = encrypt_student_data(NEW.phone);
        IF CHAR_LENGTH(encrypted_val) > 259 THEN
            SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'Encrypted phone exceeds column length (259)';
        END IF;
        SET NEW.phone = encrypted_val;
    END IF;
END//

CREATE TRIGGER student_bu_encrypt 
BEFORE UPDATE ON student 
FOR EACH ROW 
BEGIN
    DECLARE encrypted_val VARCHAR(3000);
    IF NEW.identification_number IS NOT NULL AND NOT is_encrypted(NEW.identification_number) THEN
        SET encrypted_val = encrypt_student_data(NEW.identification_number);
        IF CHAR_LENGTH(encrypted_val) > 259 THEN
            SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'Encrypted identification_number exceeds column length (259)';
        END IF;
        SET NEW.identification_number = encrypted_val;
    END IF;
    IF NEW.address IS NOT NULL AND NOT is_encrypted(NEW.address) THEN
        SET encrypted_val = encrypt_student_data(NEW.address);
        IF CHAR_LENGTH(encrypted_val) > 259 THEN
            SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'Encrypted address exceeds column length (259)';
        END IF;
        SET NEW.address = encrypted_val;
    END IF;
    IF NEW.phone IS NOT NULL AND NOT is_encrypted(NEW.phone) THEN
        SET encrypted_val = encrypt_student_data(NEW.phone);
        IF CHAR_LENGTH(encrypted_val) > 259 THEN
            SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'Encrypted phone exceeds column length (259)';
        END IF;
        SET NEW.phone = encrypted_val;
    END IF;
END//
DELIMITER ;

-- Staff Triggers
DELIMITER //
CREATE TRIGGER staff_bi_encrypt 
BEFORE INSERT ON staff 
FOR EACH ROW 
BEGIN
    DECLARE encrypted_val VARCHAR(3000);
    IF NEW.identification_number IS NOT NULL AND NOT is_encrypted(NEW.identification_number) THEN
        SET encrypted_val = encrypt_staff_data(NEW.identification_number);
        IF CHAR_LENGTH(encrypted_val) > 259 THEN
            SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'Encrypted identification_number exceeds column length (259)';
        END IF;
        SET NEW.identification_number = encrypted_val;
    END IF;
    IF NEW.address IS NOT NULL AND NOT is_encrypted(NEW.address) THEN
        SET encrypted_val = encrypt_staff_data(NEW.address);
        IF CHAR_LENGTH(encrypted_val) > 259 THEN
            SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'Encrypted address exceeds column length (259)';
        END IF;
        SET NEW.address = encrypted_val;
    END IF;
    IF NEW.phone IS NOT NULL AND NOT is_encrypted(NEW.phone) THEN
        SET encrypted_val = encrypt_staff_data(NEW.phone);
        IF CHAR_LENGTH(encrypted_val) > 259 THEN
            SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'Encrypted phone exceeds column length (259)';
        END IF;
        SET NEW.phone = encrypted_val;
    END IF;
END//

CREATE TRIGGER staff_bu_encrypt 
BEFORE UPDATE ON staff 
FOR EACH ROW 
BEGIN
    DECLARE encrypted_val VARCHAR(3000);
    IF NEW.identification_number IS NOT NULL AND NOT is_encrypted(NEW.identification_number) THEN
        SET encrypted_val = encrypt_staff_data(NEW.identification_number);
        IF CHAR_LENGTH(encrypted_val) > 259 THEN
            SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'Encrypted identification_number exceeds column length (259)';
        END IF;
        SET NEW.identification_number = encrypted_val;
    END IF;
    IF NEW.address IS NOT NULL AND NOT is_encrypted(NEW.address) THEN
        SET encrypted_val = encrypt_staff_data(NEW.address);
        IF CHAR_LENGTH(encrypted_val) > 259 THEN
            SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'Encrypted address exceeds column length (259)';
        END IF;
        SET NEW.address = encrypted_val;
    END IF;
    IF NEW.phone IS NOT NULL AND NOT is_encrypted(NEW.phone) THEN
        SET encrypted_val = encrypt_staff_data(NEW.phone);
        IF CHAR_LENGTH(encrypted_val) > 259 THEN
            SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'Encrypted phone exceeds column length (259)';
        END IF;
        SET NEW.phone = encrypted_val;
    END IF;
END//
DELIMITER ;

-- Grade Triggers (uses ARO key - ARO manages grades)
DELIMITER //
CREATE TRIGGER grade_bi_encrypt 
BEFORE INSERT ON grade 
FOR EACH ROW 
BEGIN
    DECLARE encrypted_val VARCHAR(3000);
    IF NEW.grade IS NOT NULL AND NOT is_encrypted(NEW.grade) THEN
        SET encrypted_val = encrypt_grade_data(NEW.grade);
        IF CHAR_LENGTH(encrypted_val) > 259 THEN
            SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'Encrypted grade exceeds column length (259)';
        END IF;
        SET NEW.grade = encrypted_val;
    END IF;
    IF NEW.comments IS NOT NULL AND NOT is_encrypted(NEW.comments) THEN
        SET encrypted_val = encrypt_grade_data(NEW.comments);
        IF CHAR_LENGTH(encrypted_val) > 2004 THEN
            SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'Encrypted comments exceeds column length (2004)';
        END IF;
        SET NEW.comments = encrypted_val;
    END IF;
END//

CREATE TRIGGER grade_bu_encrypt 
BEFORE UPDATE ON grade 
FOR EACH ROW 
BEGIN
    DECLARE encrypted_val VARCHAR(3000);
    IF NEW.grade IS NOT NULL AND NOT is_encrypted(NEW.grade) THEN
        SET encrypted_val = encrypt_grade_data(NEW.grade);
        IF CHAR_LENGTH(encrypted_val) > 259 THEN
            SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'Encrypted grade exceeds column length (259)';
        END IF;
        SET NEW.grade = encrypted_val;
    END IF;
    IF NEW.comments IS NOT NULL AND NOT is_encrypted(NEW.comments) THEN
        SET encrypted_val = encrypt_grade_data(NEW.comments);
        IF CHAR_LENGTH(encrypted_val) > 2004 THEN
            SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'Encrypted comments exceeds column length (2004)';
        END IF;
        SET NEW.comments = encrypted_val;
    END IF;
END//
DELIMITER ;

-- Disciplinary Record Triggers (uses DRO key - DRO manages disciplinary records)
DELIMITER //
CREATE TRIGGER disciplinary_record_bi_encrypt 
BEFORE INSERT ON disciplinary_record 
FOR EACH ROW 
BEGIN
    DECLARE encrypted_val VARCHAR(3000);
    IF NEW.descriptions IS NOT NULL AND NOT is_encrypted(NEW.descriptions) THEN
        SET encrypted_val = encrypt_disciplinary_data(NEW.descriptions);
        IF CHAR_LENGTH(encrypted_val) > 2004 THEN
            SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'Encrypted descriptions exceeds column length (2004)';
        END IF;
        SET NEW.descriptions = encrypted_val;
    END IF;
END//

CREATE TRIGGER disciplinary_record_bu_encrypt 
BEFORE UPDATE ON disciplinary_record 
FOR EACH ROW 
BEGIN
    DECLARE encrypted_val VARCHAR(3000);
    IF NEW.descriptions IS NOT NULL AND NOT is_encrypted(NEW.descriptions) THEN
        SET encrypted_val = encrypt_disciplinary_data(NEW.descriptions);
        IF CHAR_LENGTH(encrypted_val) > 2004 THEN
            SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'Encrypted descriptions exceeds column length (2004)';
        END IF;
        SET NEW.descriptions = encrypted_val;
    END IF;
END//
DELIMITER ;

-- Create Decryption Views (with SQL SECURITY DEFINER so callers don't need EXECUTE privilege)
CREATE VIEW v_guardian 
AS 
SELECT 
    id, 
    decrypt_guardian_data(phone) AS phone 
FROM guardian;

CREATE VIEW v_student 
AS 
SELECT 
    id, 
    gender, 
    decrypt_student_data(identification_number) AS identification_number,
    decrypt_student_data(address) AS address,
    decrypt_student_data(phone) AS phone,
    enrollment_year,
    guardian_id,
    guardian_relation
FROM student;

CREATE VIEW v_staff 
AS 
SELECT 
    id, 
    gender, 
    decrypt_staff_data(identification_number) AS identification_number,
    decrypt_staff_data(address) AS address,
    decrypt_staff_data(phone) AS phone,
    department,
    role
FROM staff;

CREATE VIEW v_grade 
AS 
SELECT 
    id,
    student_id,
    course_id,
    term,
    decrypt_grade_data(grade) AS grade,
    decrypt_grade_data(comments) AS comments,
    status
FROM grade;

CREATE VIEW v_disciplinary_record 
AS 
SELECT 
    id,
    student_id,
    date,
    staff_id,
    decrypt_disciplinary_data(descriptions) AS descriptions,
    status,
    created_at
FROM disciplinary_record;

USE `computing_u`;
SET @bcrypt_hash = '$2a$12$/7doXvzEmW5T8Hxrz5gAjuczBBpol58us2CS09MVN9p5SZ90TAjGm';

-- 1. Guardians + Users
INSERT INTO `user` (`id`, `email`, `password`, `accessLevel`, `last_name`, `first_name`, `loginFail`) VALUES
(1, 'john.doe@example.com', @bcrypt_hash, 1000, 'Doe', 'John', 0),
(2, 'jane.smith@example.com', @bcrypt_hash, 1000, 'Smith', 'Jane', 0);

INSERT INTO `guardian` (`id`, `phone`) VALUES
(1, '12345678'),
(2, '87654321');

-- 2. Students + Users
INSERT INTO `user` (`id`, `email`, `password`, `accessLevel`, `last_name`, `first_name`, `loginFail`) VALUES
(3, 'alice.lee@example.com', @bcrypt_hash, 100, 'Lee', 'Alice', 0),
(4, 'bob.wong@example.com', @bcrypt_hash, 100, 'Wong', 'Bob', 0),
(5, 'carol.chan@example.com', @bcrypt_hash, 100, 'Chan', 'Carol', 0);

INSERT INTO `student` (`id`, `gender`, `identification_number`, `address`, `phone`, `enrollment_year`, `guardian_id`, `guardian_relation`) VALUES
(3, 'F', 'A1234567', '123 Main St, Kowloon', '11112222', 2025, 1, 'Father'),
(4, 'M', 'B7654321', '456 Elm St, HK Island', '33334444', 2025, 1, 'Father'),
(5, 'F', 'C9876543', '789 Oak St, NT', '55556666', 2024, 2, 'Mother');

-- 3. Staff + Users
INSERT INTO `user` (`id`, `email`, `password`, `accessLevel`, `last_name`, `first_name`, `loginFail`) VALUES
(6, 'aro.admin@example.com', @bcrypt_hash, 10, 'Admin', 'ARO', 0),
(7, 'dro.admin@example.com', @bcrypt_hash, 10, 'Admin', 'DRO', 0);

INSERT INTO `staff` (`id`, `gender`, `identification_number`, `address`, `phone`, `department`, `role`) VALUES
(6, 'M', 'S1234567', 'Office 101, Academic Bldg', '99990000', 'Academic Registry', 'ARO'),
(7, 'F', 'S7654321', 'Office 102, Student Affairs', '88881111', 'Disciplinary Office', 'DRO');

-- 4. Courses
INSERT INTO `course` (`id`, `course_name`, `status`) VALUES
(8, 'Database Security', 'C'),
(9, 'Introduction to Computing', 'C'),
(10, 'Advanced Algorithms', 'C');

-- 5. Grades
INSERT INTO `grade` (`id`, `student_id`, `course_id`, `term`, `grade`, `comments`, `status`) VALUES
(101339829458964480, 3, 8, '202526S1', 'A', 'Excellent performance in SQL injection lab','C'),
(101339829458964481, 3, 9, '202526S1', 'B+', 'Good effort, improve on theory','C'),
(101339829458964482, 4, 8, '202526S1', 'A-', 'Strong understanding of encryption','C'),
(101339829458964483, 5, 10, '202425S2', 'B', 'Needs improvement in complexity analysis','C');

-- 6. Disciplinary Records
INSERT INTO `disciplinary_record` (`id`, `student_id`, `date`, `staff_id`, `descriptions`, `status`) VALUES
(111339829458964480, 4, '2025-10-01', 7, 'Late submission of assignment without prior notice', 'C'),
(121339829458964480, 5, '2025-09-15', 7, 'Talking during examination, minor infraction', 'C');

-- ensure no conflicting users
DROP USER IF EXISTS 'webapp'@'localhost';
DROP USER IF EXISTS 'function_creator_user'@'localhost';

CREATE USER 'webapp'@'localhost' IDENTIFIED BY 'secureP@ssw0rd!';
CREATE USER 'function_creator_user'@'localhost' IDENTIFIED BY 'changeMe!';

GRANT SELECT, INSERT, UPDATE ON computing_u.* TO 'webapp'@'localhost';
GRANT FILE ON *.* TO 'function_creator_user'@'localhost';

-- create/assign roles (if needed)
CREATE ROLE IF NOT EXISTS 'student_role','staff_role','guardian_role','aro_role','dro_role';
GRANT 'student_role','staff_role','guardian_role','aro_role','dro_role' TO 'webapp'@'localhost';
SET DEFAULT ROLE ALL TO 'webapp'@'localhost';

-- Grant decrypt function usage to appropriate roles based on data access
-- Students can decrypt their own data
GRANT EXECUTE ON FUNCTION computing_u.decrypt_student_data TO 'student_role';
GRANT EXECUTE ON FUNCTION computing_u.decrypt_grade_data TO 'student_role';

-- Guardians can decrypt guardian and student data (their children's data)
GRANT EXECUTE ON FUNCTION computing_u.decrypt_guardian_data TO 'guardian_role';
GRANT EXECUTE ON FUNCTION computing_u.decrypt_student_data TO 'guardian_role';
GRANT EXECUTE ON FUNCTION computing_u.decrypt_grade_data TO 'guardian_role';

-- Staff can decrypt student and staff data
GRANT EXECUTE ON FUNCTION computing_u.decrypt_student_data TO 'staff_role';
GRANT EXECUTE ON FUNCTION computing_u.decrypt_staff_data TO 'staff_role';
GRANT EXECUTE ON FUNCTION computing_u.decrypt_grade_data TO 'staff_role';
GRANT EXECUTE ON FUNCTION computing_u.decrypt_disciplinary_data TO 'staff_role';

-- ARO can decrypt student data and grade data (which they manage)
GRANT EXECUTE ON FUNCTION computing_u.decrypt_student_data TO 'aro_role';
GRANT EXECUTE ON FUNCTION computing_u.decrypt_grade_data TO 'aro_role';

-- DRO can decrypt student data, staff data, and disciplinary data (which they manage)
GRANT EXECUTE ON FUNCTION computing_u.decrypt_student_data TO 'dro_role';
GRANT EXECUTE ON FUNCTION computing_u.decrypt_staff_data TO 'dro_role';
GRANT EXECUTE ON FUNCTION computing_u.decrypt_disciplinary_data TO 'dro_role';

-- Grant permissions on views instead of base tables
GRANT SELECT ON computing_u.v_student TO 'student_role';
GRANT SELECT ON computing_u.v_grade TO 'student_role';
GRANT SELECT ON computing_u.course TO 'student_role';
GRANT SELECT ON computing_u.user TO 'student_role';

-- Guardian role permissions (can view their child's data)
GRANT SELECT ON computing_u.user TO 'guardian_role';
GRANT SELECT ON computing_u.v_guardian TO 'guardian_role';
GRANT SELECT ON computing_u.v_student TO 'guardian_role';
GRANT SELECT ON computing_u.v_grade TO 'guardian_role';
GRANT SELECT ON computing_u.course TO 'guardian_role';

-- ARO role permissions (Academic Records Officer - manages grades)
GRANT SELECT, INSERT, UPDATE ON computing_u.grade TO 'aro_role';
GRANT SELECT ON computing_u.v_student TO 'aro_role';
GRANT SELECT ON computing_u.course TO 'aro_role';
GRANT SELECT ON computing_u.user TO 'aro_role';

-- DRO role permissions (Disciplinary Records Officer - manages disciplinary records)
GRANT SELECT, INSERT, UPDATE ON computing_u.disciplinary_record TO 'dro_role';
GRANT SELECT ON computing_u.v_student TO 'dro_role';
GRANT SELECT ON computing_u.v_staff TO 'dro_role';
GRANT SELECT ON computing_u.user TO 'dro_role';

-- Staff role (general staff permissions - combination of ARO and DRO for demo)
GRANT SELECT, INSERT, UPDATE ON computing_u.grade TO 'staff_role';
GRANT SELECT, INSERT, UPDATE ON computing_u.disciplinary_record TO 'staff_role';
GRANT SELECT ON computing_u.v_student TO 'staff_role';
GRANT SELECT ON computing_u.course TO 'staff_role';
GRANT SELECT ON computing_u.user TO 'staff_role';

-- Grant all necessary permissions to webapp user for base tables (for triggers to work)
GRANT SELECT, INSERT, UPDATE ON computing_u.* TO 'webapp'@'localhost';

-- Grant roles to webapp user
GRANT 'student_role', 'staff_role', 'guardian_role', 'aro_role', 'dro_role' TO 'webapp'@'localhost';
SET DEFAULT ROLE ALL TO 'webapp'@'localhost';

-- to read key files from the hard drive. Grant this privilege:
GRANT FILE ON *.* TO 'function_creator_user'@'localhost';
-- Current key file location: /var/lib/mysql-files/keys/