CREATE DATABASE IF NOT EXISTS `labvault_wmsu_pagadian`
  CHARACTER SET utf8mb4
  COLLATE utf8mb4_unicode_ci;

USE `labvault_wmsu_pagadian`;

SET NAMES utf8mb4;
SET FOREIGN_KEY_CHECKS = 0;

DROP TABLE IF EXISTS `transaction_logs`;
DROP TABLE IF EXISTS `waitlist_entries`;
DROP TABLE IF EXISTS `borrow_requests`;
DROP TABLE IF EXISTS `equipment`;
DROP TABLE IF EXISTS `students`;
DROP TABLE IF EXISTS `admins`;

SET FOREIGN_KEY_CHECKS = 1;

CREATE TABLE `admins` (
  `id` VARCHAR(64) NOT NULL,
  `username` VARCHAR(60) NOT NULL,
  `full_name` VARCHAR(120) NOT NULL,
  `title` VARCHAR(120) NOT NULL,
  `email` VARCHAR(254) DEFAULT NULL,
  `password_hash` VARCHAR(255) NOT NULL,
  `created_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  `updated_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_admins_username` (`username`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE `students` (
  `id` VARCHAR(64) NOT NULL,
  `student_id` VARCHAR(40) NOT NULL,
  `full_name` VARCHAR(120) NOT NULL,
  `course_year` VARCHAR(80) NOT NULL,
  `email` VARCHAR(254) DEFAULT NULL,
  `password_hash` VARCHAR(255) NOT NULL,
  `is_blocked` TINYINT(1) NOT NULL DEFAULT 0,
  `blocked_reason` VARCHAR(500) DEFAULT NULL,
  `registered_at` DATE NOT NULL,
  `created_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  `updated_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_students_student_id` (`student_id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE `equipment` (
  `id` VARCHAR(64) NOT NULL,
  `asset_code` VARCHAR(40) NOT NULL,
  `name` VARCHAR(160) NOT NULL,
  `category` VARCHAR(80) NOT NULL,
  `specs` VARCHAR(500) NOT NULL,
  `total_quantity` INT NOT NULL DEFAULT 0,
  `available_quantity` INT NOT NULL DEFAULT 0,
  `condition_status` ENUM('Good', 'Damaged', 'Under Repair') NOT NULL DEFAULT 'Good',
  `location` VARCHAR(160) NOT NULL,
  `image_url` MEDIUMTEXT DEFAULT NULL,
  `updated_at` DATE NOT NULL,
  `created_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_equipment_asset_code` (`asset_code`),
  KEY `idx_equipment_category` (`category`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE `borrow_requests` (
  `id` VARCHAR(64) NOT NULL,
  `student_id` VARCHAR(40) NOT NULL,
  `student_name` VARCHAR(120) NOT NULL,
  `equipment_id` VARCHAR(64) NOT NULL,
  `equipment_name` VARCHAR(160) NOT NULL,
  `equipment_category` VARCHAR(80) NOT NULL,
  `quantity` INT NOT NULL DEFAULT 1,
  `borrow_date` DATE NOT NULL,
  `return_date` DATE NOT NULL,
  `purpose` VARCHAR(500) NOT NULL,
  `status` ENUM('Pending', 'Approved', 'Borrowed', 'Returned', 'Rejected', 'Overdue') NOT NULL DEFAULT 'Pending',
  `created_at` DATE NOT NULL,
  `approved_at` DATE DEFAULT NULL,
  `borrowed_at` DATE DEFAULT NULL,
  `returned_at` DATE DEFAULT NULL,
  `return_condition` ENUM('Good', 'Damaged', 'Under Repair') DEFAULT NULL,
  `admin_note` VARCHAR(500) DEFAULT NULL,
  PRIMARY KEY (`id`),
  KEY `idx_requests_student_id` (`student_id`),
  KEY `idx_requests_equipment_id` (`equipment_id`),
  KEY `idx_requests_status` (`status`),
  CONSTRAINT `fk_requests_student`
    FOREIGN KEY (`student_id`) REFERENCES `students` (`student_id`)
    ON DELETE CASCADE ON UPDATE CASCADE,
  CONSTRAINT `fk_requests_equipment`
    FOREIGN KEY (`equipment_id`) REFERENCES `equipment` (`id`)
    ON DELETE RESTRICT ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE `waitlist_entries` (
  `id` VARCHAR(64) NOT NULL,
  `equipment_id` VARCHAR(64) NOT NULL,
  `equipment_name` VARCHAR(160) NOT NULL,
  `student_id` VARCHAR(40) NOT NULL,
  `student_name` VARCHAR(120) NOT NULL,
  `requested_qty` INT NOT NULL DEFAULT 1,
  `preferred_borrow_date` DATE NOT NULL,
  `preferred_return_date` DATE NOT NULL,
  `purpose` VARCHAR(500) NOT NULL,
  `joined_at` DATE NOT NULL,
  `status` ENUM('Waiting', 'Notified') NOT NULL DEFAULT 'Waiting',
  PRIMARY KEY (`id`),
  KEY `idx_waitlist_equipment_id` (`equipment_id`),
  KEY `idx_waitlist_student_id` (`student_id`),
  CONSTRAINT `fk_waitlist_equipment`
    FOREIGN KEY (`equipment_id`) REFERENCES `equipment` (`id`)
    ON DELETE CASCADE ON UPDATE CASCADE,
  CONSTRAINT `fk_waitlist_student`
    FOREIGN KEY (`student_id`) REFERENCES `students` (`student_id`)
    ON DELETE CASCADE ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE `transaction_logs` (
  `id` VARCHAR(64) NOT NULL,
  `timestamp_label` VARCHAR(32) NOT NULL,
  `actor` VARCHAR(120) NOT NULL,
  `action` ENUM(
    'REQUEST_SUBMITTED',
    'REQUEST_APPROVED',
    'REQUEST_REJECTED',
    'MARKED_BORROWED',
    'MARKED_RETURNED',
    'OVERDUE_DETECTED',
    'WAITLIST_JOINED',
    'EQUIPMENT_ADDED',
    'EQUIPMENT_UPDATED',
    'EQUIPMENT_DELETED',
    'STUDENT_BLOCKED',
    'STUDENT_UNBLOCKED',
    'STUDENT_DELETED',
    'CUSTODIAN_UPDATED'
  ) NOT NULL,
  `summary` VARCHAR(500) NOT NULL,
  `equipment_name` VARCHAR(160) DEFAULT NULL,
  `student_id` VARCHAR(40) DEFAULT NULL,
  `status_after` ENUM('Pending', 'Approved', 'Borrowed', 'Returned', 'Rejected', 'Overdue') DEFAULT NULL,
  `created_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  KEY `idx_logs_action` (`action`),
  KEY `idx_logs_student_id` (`student_id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

INSERT INTO `equipment` (
  `id`, `asset_code`, `name`, `category`, `specs`,
  `total_quantity`, `available_quantity`, `condition_status`, `location`, `updated_at`
) VALUES
  ('eq-2', 'LAB-MCU-04', 'Arduino Uno R4 WiFi Kit', 'Microcontrollers', '32-bit MCU · Breadboard · Sensor Pack', 12, 10, 'Good', 'Cabinet B2 · Embedded Bench', CURDATE()),
  ('eq-5', 'LAB-NET-05', 'MikroTik hEX RB750Gr3 Router', 'Networking', '5x Gigabit Ethernet · RouterOS', 5, 3, 'Good', 'Net Rack 2 · Lab 204', CURDATE()),
  ('eq-7', 'LAB-AV-01', 'Epson EB-FH52 Wireless Projector', 'Audio / Visual', '4000 Lumens · Full HD 1080p · HDMI', 3, 2, 'Good', 'Media Locker · Lab 201', CURDATE());

INSERT INTO `students` (
  `id`, `student_id`, `full_name`, `course_year`, `email`, `password_hash`, `is_blocked`, `blocked_reason`, `registered_at`
) VALUES
  ('stu-1', '2024-00142', 'Andrea Mae Santos', 'BSCS - 3A', 'andrea.santos@wmsu.edu.ph', '', 0, NULL, DATE_SUB(CURDATE(), INTERVAL 60 DAY)),
  ('stu-2', '2024-00289', 'Rafael Cruz', 'BSIT - 2B', 'rafael.cruz@wmsu.edu.ph', '', 0, NULL, DATE_SUB(CURDATE(), INTERVAL 45 DAY)),
  ('stu-3', '2023-01054', 'Katrina Lim', 'BSCpE - 4A', 'katrina.lim@wmsu.edu.ph', '', 0, NULL, DATE_SUB(CURDATE(), INTERVAL 90 DAY)),
  ('stu-4', '2023-00877', 'Jericho Mendoza', 'BSIT - 3C', 'jericho.mendoza@wmsu.edu.ph', '', 1, 'Unreturned equipment past due date (Arduino Uno R4 WiFi Kit)', DATE_SUB(CURDATE(), INTERVAL 75 DAY));

INSERT INTO `borrow_requests` (
  `id`, `student_id`, `student_name`, `equipment_id`, `equipment_name`, `equipment_category`,
  `quantity`, `borrow_date`, `return_date`, `purpose`, `status`, `created_at`, `approved_at`, `borrowed_at`
) VALUES
  ('REQ-1041', '2024-00142', 'Andrea Mae Santos', 'eq-2', 'Arduino Uno R4 WiFi Kit', 'Microcontrollers', 1, CURDATE(), DATE_ADD(CURDATE(), INTERVAL 3 DAY), 'CS302 Embedded IoT sensor prototype demo', 'Pending', CURDATE(), NULL, NULL),
  ('REQ-1039', '2024-00142', 'Andrea Mae Santos', 'eq-7', 'Epson EB-FH52 Wireless Projector', 'Audio / Visual', 1, CURDATE(), DATE_ADD(CURDATE(), INTERVAL 5 DAY), 'Capstone defense dry-run presentation in Lab 201', 'Approved', DATE_SUB(CURDATE(), INTERVAL 1 DAY), CURDATE(), NULL),
  ('REQ-1028', '2023-00877', 'Jericho Mendoza', 'eq-2', 'Arduino Uno R4 WiFi Kit', 'Microcontrollers', 2, DATE_SUB(CURDATE(), INTERVAL 10 DAY), DATE_SUB(CURDATE(), INTERVAL 4 DAY), 'Smart irrigation sensor node assembly', 'Overdue', DATE_SUB(CURDATE(), INTERVAL 11 DAY), DATE_SUB(CURDATE(), INTERVAL 10 DAY), DATE_SUB(CURDATE(), INTERVAL 10 DAY));

INSERT INTO `waitlist_entries` (
  `id`, `equipment_id`, `equipment_name`, `student_id`, `student_name`,
  `requested_qty`, `preferred_borrow_date`, `preferred_return_date`, `purpose`, `joined_at`, `status`
) VALUES
  ('WL-201', 'eq-2', 'Arduino Uno R4 WiFi Kit', '2023-01054', 'Katrina Lim', 1, CURDATE(), DATE_ADD(CURDATE(), INTERVAL 3 DAY), 'Ultrasonic obstacle avoidance test bench', DATE_SUB(CURDATE(), INTERVAL 1 DAY), 'Waiting');

INSERT INTO `transaction_logs` (
  `id`, `timestamp_label`, `actor`, `action`, `summary`, `equipment_name`, `student_id`, `status_after`
) VALUES
  ('LOG-9003', DATE_FORMAT(DATE_SUB(NOW(), INTERVAL 3 DAY), '%Y-%m-%d %H:%i'), 'Lab Custodian', 'STUDENT_BLOCKED', 'Blocked student 2023-00877 (Jericho Mendoza) due to overdue Arduino Uno R4 WiFi Kit', NULL, '2023-00877', NULL),
  ('LOG-9004', DATE_FORMAT(NOW(), '%Y-%m-%d %H:%i'), 'Andrea Mae Santos', 'REQUEST_SUBMITTED', 'Submitted borrow request REQ-1041 for 1x Arduino Uno R4 WiFi Kit', 'Arduino Uno R4 WiFi Kit', '2024-00142', 'Pending');
