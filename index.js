const express = require('express');
const cors = require('cors');
const path = require('path');
const bodyParser = require('body-parser');
const bcrypt = require('bcrypt');
const con = require('./DB_Conn.js'); // Your database connection module

const app = express();
app.use(cors());
const publicpath = path.join(__dirname, 'public');

// Middleware
app.use(bodyParser.urlencoded({ extended: true }));
app.use(express.static(publicpath)); // Serve static files (CSS, JS, images, etc.)

// Routes
app.get('/Home', (req, res) => {
    res.sendFile(path.join(publicpath, 'home.html'));
});

// Serve the sign up page
app.get('/signup', (req, res) => {
    res.sendFile(path.join(publicpath, 'signup.html'));
});

// Sign Up (Register) route for new users
app.post('/register', (req, res) => {
    const { username, password, email } = req.body;
    if (!username || !password || !email) {
        return res.status(400).send('All fields are required');
    }
    // Hash the password
    bcrypt.hash(password, 10, (err, hashedPassword) => {
        if (err) {
            console.error('Hashing error:', err);
            return res.status(500).send('Encryption error');
        }
        // Insert user into the database
        const sql = "INSERT INTO users (username, password, email) VALUES (?, ?, ?)";
        const values = [username, hashedPassword, email];
        con.query(sql, values, (err, result) => {
            if (err) {
                console.error("Error executing query:", err);
                return res.status(500).send('Database error');
            }
            console.log("User registered successfully:", result);
            res.redirect('/Login'); // Redirect to login after successful registration
        });
    });
});

app.get('/Login', (req, res) => {
    res.sendFile(path.join(publicpath, 'Login.html'));
});

app.get('/Registration', (req, res) => {
    res.sendFile(path.join(publicpath, 'Registration.html'));
});

app.post('/RegistrationValidation', (req, res) => {
    const name = req.body.name;
    const email = req.body.email;
    const password = req.body.psw;
    const cpass = req.body.cpass;

    // Check if password and confirm password match
    if (password !== cpass) {
        return res.status(400).send('Passwords do not match');
    }

    // Hash the password
    bcrypt.hash(password, 10, (err, hashedPassword) => {
        if (err) {
            console.error('Hashing error:', err);
            return res.status(500).send('Encryption error');
        }

        // Insert data into the database
        const sql = "INSERT INTO user (name, email, password, address, gender, hobbies) VALUES (?, ?, ?, ?, ?, ?)";
        const values = [name, email, hashedPassword, address, gender, hobbies];

        con.query(sql, values, (err, result) => {
            if (err) {
                console.error("Error executing query:", err);
                return res.status(500).send('Database error');
            }
            console.log("Data inserted successfully:", result);
            res.redirect('/registration-success.html'); // Redirect to the success page after registration
        });
    });
});

app.post('/LoginValidation', (req, res) => {
    const uname = req.body.username;
    const pass = req.body.password;

    // Allow login by username or email
    const sql = 'SELECT * FROM users WHERE username = ? OR email = ?';
    con.query(sql, [uname, uname], function (err, result) {
        if (err) {
            console.error('Login error:', err);
            return res.status(500).send('Database error');
        }

        if (result.length === 0) {
            return res.status(401).send('Invalid username/email or password');
        }

        const storedHash = result[0].password;
        bcrypt.compare(pass, storedHash, function (err, isMatch) {
            if (err) {
                console.error('Compare error:', err);
                return res.status(500).send('Encryption error');
            }

            if (isMatch) {
                res.redirect('/events.html'); // Use redirect for proper navigation
            } else {
                res.status(401).send('Invalid username/email or password');
            }
        });
    });
});

// Fallback route for unmatched paths
app.get('*', (req, res) => {
    res.sendFile(path.join(publicpath, 'Pagenotfound.html'));
});

// Start the server
app.listen(6606, () => {
    console.log('Server is running on port 6606');
});
