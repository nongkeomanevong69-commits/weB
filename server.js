const express = require('express');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const cors = require('cors');
const app = express();

// Middleware
app.use(express.json());
app.use(cors());

// Secret key สำหรับ JWT
const JWT_SECRET = 'your-secret-key-change-this-in-production';

// Database จำลอง
let users = [];

// Middleware สำหรับตรวจสอบ token
const authenticateToken = (req, res, next) => {
    const authHeader = req.headers['authorization'];
    const token = authHeader && authHeader.split(' ')[1];

    if (!token) {
        return res.status(401).json({ message: 'ไม่พบ token' });
    }

    jwt.verify(token, JWT_SECRET, (err, user) => {
        if (err) {
            return res.status(403).json({ message: 'Token ไม่ถูกต้อง' });
        }
        req.user = user;
        next();
    });
};

// Route: Register
app.post('/api/register', async (req, res) => {
    try {
        const { username, password } = req.body;

        // ตรวจสอบข้อมูล
        if (!username || !password) {
            return res.status(400).json({ 
                success: false, 
                message: 'กรุณากรอกข้อมูลให้ครบถ้วน' 
            });
        }

        // ตรวจสอบว่า username ซ้ำหรือไม่
        const existingUser = users.find(u => u.username === username);
        if (existingUser) {
            return res.status(400).json({ 
                success: false, 
                message: 'Username นี้มีผู้ใช้งานแล้ว' 
            });
        }

        // Hash password
        const hashedPassword = await bcrypt.hash(password, 10);

        // สร้าง user ใหม่
        const newUser = {
            id: users.length + 1,
            username,
            password: hashedPassword
        };

        users.push(newUser);

        res.status(201).json({ 
            success: true, 
            message: 'สมัครสมาชิกสำเร็จ',
            user: { id: newUser.id, username: newUser.username }
        });
        users.push(newUser);
        console.log('📝 New user registered:', username);
        console.log('📝 New user registered:', password);
        console.log('📊 Total users:', users.length);
        console.log('👥 All users:', users.map(u => u.username).join(', '));

    } catch (error) {
        res.status(500).json({ 
            success: false, 
            message: 'เกิดข้อผิดพลาดในระบบ' 
        });
    }
});

// Route: Login
app.post('/api/login', async (req, res) => {
    try {
        const { username, password } = req.body;

        // ตรวจสอบข้อมูล
        if (!username || !password) {
            return res.status(400).json({ 
                success: false, 
                message: 'กรุณากรอก Username และ Password' 
            });
        }

        // หา user
        const user = users.find(u => u.username === username);
        if (!user) {
            return res.status(401).json({ 
                success: false, 
                message: 'Username หรือ Password ไม่ถูกต้อง' 
            });
        }

        // ตรวจสอบ password
        const isPasswordValid = await bcrypt.compare(password, user.password);
        if (!isPasswordValid) {
            return res.status(401).json({ 
                success: false, 
                message: 'Username หรือ Password ไม่ถูกต้อง' 
            });
        }

        // สร้าง JWT token
        const token = jwt.sign(
            { id: user.id, username: user.username },
            JWT_SECRET,
            { expiresIn: '24h' }
        );

        res.json({ 
            success: true, 
            message: 'เข้าสู่ระบบสำเร็จ',
            token,
            user: { id: user.id, username: user.username }
        });

    } catch (error) {
        res.status(500).json({ 
            success: false, 
            message: 'เกิดข้อผิดพลาดในระบบ' 
        });
    }
});

// Route: Get User Profile (ต้องมี token)
app.get('/api/profile', authenticateToken, (req, res) => {
    const user = users.find(u => u.id === req.user.id);
    if (!user) {
        return res.status(404).json({ message: 'ไม่พบผู้ใช้งาน' });
    }

    res.json({ 
        success: true,
        user: { 
            id: user.id, 
            username: user.username 
        }
    });
});

// Route: Forgot Password (ส่ง email จำลอง)
app.post('/api/forgot-password', async (req, res) => {
    try {
        const { username } = req.body;

        const user = users.find(u => u.username === username);
        if (!user) {
            // ไม่ควรบอกว่าไม่พบ user เพื่อความปลอดภัย
            return res.json({ 
                success: true, 
                message: 'หากพบ Username จะส่ง email รีเซ็ตรหัสผ่านให้คุณ' 
            });
        }

        // ในการใช้งานจริง ควรสร้าง reset token และส่ง email
        console.log(`Reset password link for ${username}`);

        res.json({ 
            success: true, 
            message: 'ส่ง email รีเซ็ตรหัสผ่านเรียบร้อยแล้ว' 
        });

    } catch (error) {
        res.status(500).json({ 
            success: false, 
            message: 'เกิดข้อผิดพลาดในระบบ' 
        });
    }
});

// Health check
app.get('/api/health', (req, res) => {
    res.json({ status: 'OK', message: 'Server is running' });
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => {
    console.log(`Server is running on port ${PORT}`);
    console.log(`API endpoints:`);
    console.log(`  POST http://localhost:${PORT}/api/register`);
    console.log(`  POST http://localhost:${PORT}/api/login`);
    console.log(`  GET  http://localhost:${PORT}/api/profile`);
    console.log(`  POST http://localhost:${PORT}/api/forgot-password`);
});