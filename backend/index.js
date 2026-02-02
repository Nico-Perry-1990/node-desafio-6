import express from 'express';
import cors from 'cors';
import jwt from 'jsonwebtoken';
import bcrypt from 'bcryptjs';
import pool from './db.js';
import 'dotenv/config';

const app = express();
const PORT = process.env.PORT || 3000;

app.use(cors());
app.use(express.json());
app.use((req, res, next) => {
    console.log(`[${new Date().toLocaleString()}] Solicitud recibida: ${req.method} en la ruta ${req.url}`);
    next();
});

const verificarCredencialesMiddleware = (req, res, next) => {
    const { email, password } = req.body;
    if (!email || !password) {
        return res.status(400).json({ message: "Email y password son obligatorios." });
    }
    next();
};

const validarTokenMiddleware = (req, res, next) => {
    const authorization = req.header("Authorization");
    if (!authorization) {
        return res.status(401).json({ message: "No se proporcionó un token de acceso." });
    }

    const token = authorization.split("Bearer ")[1];
    try {

        const payload = jwt.verify(token, process.env.JWT_SECRET);
        req.user_email = payload.email; 
        next();
    } catch (error) {
        res.status(401).json({ message: "Token inválido o sesión expirada." });
    }
};

app.post("/usuarios", verificarCredencialesMiddleware, async (req, res) => {
    try {
        const { email, password, rol, lenguage } = req.body;
        const salt = bcrypt.genSaltSync(10);
        const passwordEncriptada = bcrypt.hashSync(password, salt);
        
        const query = "INSERT INTO usuarios (email, password, rol, lenguage) VALUES ($1, $2, $3, $4) RETURNING *";
        await pool.query(query, [email, passwordEncriptada, rol, lenguage]);
        
        res.status(201).json({ message: "Usuario registrado con éxito 😀." });
    } catch (error) {
        res.status(500).json({ message: "Error al registrar el usuario: " + error.message });
    }
});


app.post("/login", verificarCredencialesMiddleware, async (req, res) => {
    try {
        const { email, password } = req.body;
        const query = "SELECT * FROM usuarios WHERE email = $1";
        const { rows: [usuario], rowCount } = await pool.query(query, [email]);

        if (!rowCount || !bcrypt.compareSync(password, usuario.password)) {
            return res.status(401).json({ message: "Email o contraseña incorrectos 🙁." });
        }

        const token = jwt.sign({ email }, process.env.JWT_SECRET, { expiresIn: '2h' });
        res.json({ token });
    } catch (error) {
        res.status(500).json({ message: "Error en el servidor: " + error.message });
    }
});

app.get("/usuarios", validarTokenMiddleware, async (req, res) => {
    try {
        const query = "SELECT email, rol, lenguage FROM usuarios WHERE email = $1";
        const { rows: [usuario] } = await pool.query(query, [req.user_email]);
        
        if (!usuario) {
            return res.status(404).json({ message: "Usuario no encontrado." });
        }
        res.json([usuario]);
    } catch (error) {
        res.status(500).json({ message: "Error al obtener perfil: " + error.message });
    }
});

app.listen(PORT, () => console.log(`SV UP en puerto ${PORT}`));