Software required:
-Docker Desktop
-Python 3.10+
-VSCode (or terminal)
*I used VScode
-MySQLconnector (mysql-connector-python)

-Flask
-bcrypt
-python-dotenv
*These 3 can be downloaded in VScode as a plug in

You can also use:
pip install -r requirements.txt

requirements.txt:
flask
mysql-connector-python
bcrypt
python-dotenv

Steps:
1. Launch the docker ( Password was changed due to PowerShell syntax issues)

In PowerShell:
docker run -d --name ps \
-e MYSQL_ROOT_PASSWORD=secret123 \
-p 3306:3306 percona/percona-server:8.0

Enter container:
docker exec -it ps bash

Create folder for encryption keys and copy them inside container:
(remember to change director to the correct folder)
mkdir -p /var/lib/mysql-files/keys/

mkdir -p /var/lib/mysql-files/keys/

Then copy the key files (aro_key.txt, dro_key.txt, etc.) into that directory

On host pc:
docker cp keys/. ps:/var/lib/mysql-files/keys/

Connect to MySQL inside Docker:

mysql -u root -psecret123

2. Import the database schema

Inside MySQL prompt:
SET GLOBAL log_bin_trust_function_creators = 1;
SOURCE /tmp/projectver2.sql;

(Or copy the file to /tmp before that: 
docker cp projectver2.sql ps:/tmp/   )

When you run the above, you should see Query OK and no errors

Verify if encryption works:

USE computing_u;
SELECT identification_number FROM student;       -- shows ENC1:... ciphertext
SELECT * FROM v_student;                         -- shows decrypted plaintext

If you see this, the DB, triggers and key files are good

3. Run the Flask web app

.env: (Which should be already there)
DB_USER=webapp
DB_PASSWORD=secureP@ssw0rd!
DB_HOST=localhost
DB_PORT=3306
DB_NAME=computing_u
SECRET_KEY=myverysecretflasksessionkey

Start app: (In VScode)
python app.py


Go to  http://127.0.0.1:5000/


Test logins:
Guardian	john.doe@example.com	
Student		alice.lee@example.com	
Staff/ARO	aro.admin@example.com	
Staff/DRO	dro.admin@example.com

All password: abc


