const jwt = require('jsonwebtoken');
const bcrypt = require('bcryptjs');
// JWT signing key is read from the environment — never hard-code it in source.
const SECRET_KEY = process.env.JWT_SECRET; // e.g. set JWT_SECRET in your shell or .env (not committed)

// 1. Create Users Table (Add this to your db.serialize block)
db.run("CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY, email TEXT UNIQUE, password TEXT)");

// 2. Register Endpoint
app.post('/api/register', async (req, res) => {
    const { email, password } = req.body;
    const hashedPassword = await bcrypt.hash(password, 10);
    
    db.run("INSERT INTO users (email, password) VALUES (?, ?)", [email, hashedPassword], (err) => {
        if (err) return res.status(400).json({ error: "Email already exists" });
        res.json({ message: "User created!" });
    });
});

// 3. Login Endpoint
app.post('/api/login', (req, res) => {
    const { email, password } = req.body;
    
    db.get("SELECT * FROM users WHERE email = ?", [email], async (err, user) => {
        if (!user || !(await bcrypt.compare(password, user.password))) {
            return res.status(401).json({ error: "Invalid credentials" });
        }
        
        const token = jwt.sign({ userId: user.id }, SECRET_KEY, { expiresIn: '1h' });
        res.json({ token });
    });
});

// 4. Middleware to protect your data
const authenticate = (req, res, next) => {
    const token = req.headers['authorization'];
    if (!token) return res.status(403).json({ error: "No token provided" });
    
    jwt.verify(token, SECRET_KEY, (err, decoded) => {
        if (err) return res.status(401).json({ error: "Unauthorized" });
        req.userId = decoded.userId;
        next();
    });
};

// Update your existing stats route to be protected:
app.get('/api/stats', authenticate, (req, res) => { 
    /* ... your existing code ... */ 
});