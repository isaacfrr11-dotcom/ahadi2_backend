// server.js

// 1. Carregar variáveis de ambiente e importar módulos
require('dotenv').config(); 
const express = require('express');
const cors = require('cors'); 
const { Pool } = require('pg'); // Driver PostgreSQL
const bcrypt = require('bcrypt'); // Criptografia de senha

const app = express();
const PORT = process.env.PORT || 3000; 
const SALT_ROUNDS = parseInt(process.env.BCRYPT_SALT_ROUNDS) || 10;

// 2. Configurar a Conexão com o PostgreSQL
const pool = new Pool({
    user: process.env.PG_USER,
    host: process.env.PG_HOST,
    database: process.env.PG_DATABASE,
    password: process.env.PG_PASSWORD,
    port: process.env.PG_PORT,
    ssl: {
        rejectUnauthorized: false
    }
});

// Middleware: permite que o servidor entenda JSON
app.use(express.json()); 

// Middleware: permite comunicação do frontend (CORS)
app.use(cors({
    origin: '*', 
    methods: 'GET,HEAD,PUT,PATCH,POST,DELETE',
    credentials: true,
    allowedHeaders: ['Content-Type', 'Authorization'], 
}));




// ROTA DE TESTE: Para verificar se o servidor está ativo
app.get('/', (req, res) => {
    res.send('Servidor Ahadi Backend está funcionando!');
});


// 3. ROTA: Cadastrar Novo Usuário
app.post('/api/criar-conta', async (req, res) => {
    const { nome, email, usuario, senha } = req.body;

    if (!nome || !email || !usuario || !senha) {
        return res.status(400).json({ success: false, message: "Todos os campos são obrigatórios." });
    }

    try {
        // 3a. Criptografar a Senha
        const senhaHash = await bcrypt.hash(senha, SALT_ROUNDS);

        // 3b. Query SQL para Inserir o Usuário
        const query = `
            INSERT INTO usuarios (nome, email, usuario, senha_hash)
            VALUES ($1, $2, $3, $4)
            RETURNING id, nome, email, usuario;
        `;
        const values = [nome, email, usuario, senhaHash];

        const result = await pool.query(query, values);

        return res.status(201).json({ 
            success: true, 
            message: "Conta criada com sucesso!",
            usuario: result.rows[0] 
        });

    } catch (error) {
        console.error('Erro no cadastro:', error);

        if (error.code === '23505') { 
            return res.status(409).json({ success: false, message: "Email ou Nome de Usuário já cadastrado." });
        }
        
        return res.status(500).json({ success: false, message: "Erro interno do servidor ao tentar cadastrar." });
    }
});


// ------------------------------------
// 3. ROTA: Autenticar Login de Usuário
// ------------------------------------
app.post('/api/login', async (req, res) => {
    const { usuarioOuEmail, senha } = req.body;

    if (!usuarioOuEmail || !senha) {
        return res.status(400).json({ success: false, message: "Preencha o usuário/email e a senha." });
    }

    try {
        // 3a. Busca o usuário no banco de dados (pode ser por usuário OU email)
        const query = `
            SELECT id, nome, usuario, email, senha_hash 
            FROM usuarios 
            WHERE usuario = $1 OR email = $1
        `;
        const result = await pool.query(query, [usuarioOuEmail]);

        const usuarioEncontrado = result.rows[0];

        // 3b. Verifica se o usuário existe
        if (!usuarioEncontrado) {
            return res.status(401).json({ success: false, message: "Usuário ou senha incorretos." });
        }

        // 3c. Compara a senha enviada (texto puro) com o hash salvo (segurança do bcrypt)
        const senhaCorreta = await bcrypt.compare(senha, usuarioEncontrado.senha_hash);

        if (!senhaCorreta) {
            return res.status(401).json({ success: false, message: "Usuário ou senha incorretos." });
        }

        // 3d. Sucesso: Login bem-sucedido
        // Remove o hash da resposta (segurança)
        const { senha_hash, ...dadosUsuario } = usuarioEncontrado;

        return res.status(200).json({
            success: true,
            message: "Login bem-sucedido!",
            usuario: dadosUsuario // Retorna o ID, nome, email, usuário
        });

    } catch (error) {
        console.error('Erro no login:', error);
        return res.status(500).json({ success: false, message: "Erro interno do servidor durante o login." });
    }
});


// 4. Iniciar o Servidor
app.listen(PORT, () => {
    console.log(`Servidor rodando em http://localhost:${PORT}`);
    console.log(`Porta do BD: ${process.env.PG_PORT}`);
});