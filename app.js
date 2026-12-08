const express = require('express')
const bcrypt = require('bcrypt')

const path = require('path')

const {open} = require('sqlite')
const sqlite3 = require('sqlite3')
const http = require('http')
const cors = require('cors')
const { Server } = require('socket.io')

const jwt = require('jsonwebtoken')

const app = express()

app.use((req, res, next) => {
  res.header('Access-Control-Allow-Origin', 'https://pulsechat-frontend-two.vercel.app')
  res.header('Access-Control-Allow-Methods', 'GET, POST, PUT, DELETE, OPTIONS')
  res.header('Access-Control-Allow-Headers', 'Content-Type, Authorization')
  res.header('Access-Control-Allow-Credentials', 'true')
  if (req.method === 'OPTIONS') {
    return res.sendStatus(200)
  }
  next()
})

// Express app ni http server and Socket.IO  tho connect cheyyadam
const server = http.createServer(app)
const io = new Server(server, {
    cors:{
        origin: '*', // frontend ni yekkadanundhi inaa connect cheyyadaniki
        methods: ['GET', 'POST']
    }
})

const corsOptions = {
  origin: 'https://pulsechat-frontend-two.vercel.app',
  methods: ['GET', 'POST', 'PUT', 'DELETE', 'OPTIONS'],
  allowedHeaders: ['Content-Type', 'Authorization'],
  credentials: true
}

app.use(cors(corsOptions))


app.use(express.json())
const dbPath = path.join(__dirname, 'myDataBase.db')
let db;

// initializeDbAndServer----

const initializeDbAndServer = async () =>{
    try{
        db = await open({
            filename:dbPath,
            driver:sqlite3.Database
        })
        // 1. Enable Foreign Keys ---
        await db.exec('PRAGMA foreign_keys = ON;')

        //2. user Table created ---
        await db.exec(`
      CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT NOT NULL UNIQUE,
        name TEXT NOT NULL,
        password TEXT NOT NULL,
        created_at DATETIME DEFAULT CURRENT_TIMESTAMP
      );
    `);

    // 3. Messages Table created
    await db.exec(`
      CREATE TABLE IF NOT EXISTS messages (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        sender_id INTEGER NOT NULL,
        receiver_id INTEGER NOT NULL,
        content TEXT NOT NULL,
        created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY (sender_id) REFERENCES users(id) ON DELETE CASCADE,
        FOREIGN KEY (receiver_id) REFERENCES users(id) ON DELETE CASCADE
      );
    `);

    // 4. Index (find the history)
    await db.exec(`
      CREATE INDEX IF NOT EXISTS idx_chat_history 
      ON messages (sender_id, receiver_id, created_at);
    `);

    console.log("Database & Tables Ready!");
        /*server.listen(5000, ()=>{
            console.log("Server Running At http://localhost:5000")
        })*/
       const PORT = process.env.PORT || 5000
       server.listen(PORT, () => {
        console.log(`Server running on port ${PORT}`)
    })
    } catch (e) {
        console.log(`DB Error: ${e.message}`)
        process.exit(1)
    }
}

initializeDbAndServer()

/*------------------------------------------------
Authontication Middleware (http API's Kosam)
-------------------------------------------------*/

const authonticationToken = (request, response, next) =>{
    let jwt_token;
    const authHeader = request.headers['authorization']

    if (authHeader !== undefined) {
        jwt_token = authHeader.split(' ')[1]
    }

    if (jwt_token === undefined) {
        return response.status(401).send({message:'Invalid Access Token'})
    }

    jwt.verify(jwt_token, 'SECRETE_KEY', (error, payload) =>{
        if(error){
            return response.status(401).send({message:'Invalid Access Token'})
        }
        else{
            request.user = payload
            next()
        }
    })
}


/*-------------------------------------------
 1.API------CREATE USER API FOR REGISTRATION API---
---------------------------------------------*/


app.post('/user/register', async (request, response) => {
    try {
        const { username, name, password } = request.body

        // Validate input presence and data types
        if (
            typeof username !== 'string' ||
            typeof name !== 'string' ||
            typeof password !== 'string' ||
            !username.trim() ||
            !name.trim() ||
            !password
        ) {
            return response.status(400).send({
                message: 'All fields are required'
            })
        }

        const cleanUsername = username.trim()
        const cleanName = name.trim()

        // Username length validation
        if (cleanUsername.length < 3 || cleanUsername.length > 50) {
            return response.status(400).send({
                message: 'Username must be 3-50 characters'
            })
        }

        // Password length validation
        if (password.length < 8 || password.length > 72) {
            return response.status(400).send({
                message: 'Password must be 8-72 characters'
            })
        }

        // Hash password
        const hashedPassword = await bcrypt.hash(password, 10)

        // Insert user using parameterized query array
        const registerQuery = `
            INSERT INTO users (username, name, password)
            VALUES (?, ?, ?);
        `

       const result = await db.run(registerQuery, [
            cleanUsername,
            cleanName,
            hashedPassword
        ])

        // లైవ్‌లో ఉన్న యూజర్స్‌కి కొత్త కాంటాక్ట్ వెంటనే కనిపించడానికి
        io.emit('new_user_registered', {
            id: result.lastID,
            username: cleanUsername,
            name: cleanName
        })

        return response.status(201).send({
            message: 'New User Created Successfully'
        })

    } catch (error) {
        // Handle duplicate username constraint
        if (error.code === 'SQLITE_CONSTRAINT') {
            return response.status(400).send({
                message: 'Username already exists'
            })
        }

        console.log(`Registration Error: ${error.message}`)

        return response.status(500).send({
            message: 'Internal Server Error'
        })
    }
})

/*-------------------------------------------
 2.API------LOGIN API FOR  UserRegistration API---
---------------------------------------------*/


app.post('/user/login', async (request, response) =>{
    try{
        // 1. validation presence and Datatype ---
        const {username, password} = request.body

        if (
            typeof username !== 'string' || 
            typeof password !== 'string' ||
            !username.trim() || !password
        ) {
            return response.status(400).send({message: 'Username and Password Required'})
        }

        const cleanUsername = username.trim()
        // 2. Fetch Username From Database----
        const query = `
            SELECT * FROM users WHERE username = ?
        `
        const dbUser = await db.get(query, [cleanUsername])

        if (!dbUser){
            //3. dbUser === empty user lekapotey 
            return response.status(400).send({
                message:'Invalid User'
            })
        }

        //4. hash password compared ---
        const comparePassword = await bcrypt.compare(password, dbUser.password);
        if(!comparePassword) {
            return response.status(400).send({
                message:'Invalid Password'
            })
        }

        //5. User Successfully Login To Assign the Jwt Token---

        const payload = {id: dbUser.id, 
            username :dbUser.username
        }
        const jwtToken = jwt.sign(payload, 'SECRETE_KEY')
        response.status(200).send({jwtToken})
    } catch(error){
        console.log(`Login ERROR : ${error.message}`)

        return response.status(500).send({
            message: 'Internal Server Error'
        })
    }
})


/*-------------------------------------------
 3.API------ User Profile API ----
---------------------------------------------*/

app.get('/user/profile', authonticationToken, async (request, response) =>{
    try{
        const {username} = request.user
        const getUserProfile = `
            SELECT id, username, name, created_at FROM users WHERE username = ?
        `
        const getProfile = await db.get(getUserProfile, [username])
        return response.status(200).send(getProfile)

    }catch(error){
        return response.status(500).send('Internal Server Error')
    }
})


//4. GET ALL USERS EXCEPT ME ---

app.get('/users', authonticationToken, async (request, response) =>{
    try{
        const currentUserId = request.user.id
        const getAllUsers = `
            SELECT id, username, name FROM users WHERE id != ?
        `
        const getAll = await db.all(getAllUsers, [currentUserId])
        return response.status(200).send(getAll)

    }catch(error){
        return response.status(500).send('Internal Server Error')
    }
})

//.5 get past message (chat history load cheyyadaniki---)

app.get('/messages/:receiverId', authonticationToken, async (request, response) =>{
    try{
        const currentUserId = request.user.id 
        const {receiverId} = request.params
        const chatQuery = `
            SELECT id, sender_id, receiver_id, content, created_at
                FROM messages
            WHERE (sender_id = ? AND receiver_id = ?) 
            or (sender_id = ? AND receiver_id = ?)
            ORDER BY created_at ASC
        `

        const message = await db.all(chatQuery, 
            [currentUserId, receiverId, 
            receiverId, currentUserId])

        return response.status(200).send(message)
    }catch(error){
        return response.status(500).send({message:'Internal Server Error'})
    }
})

// DELETE API 
app.delete('/users/:userId', async (request, response) =>{
    const {userId} = request.params
    const deleteQuesry=`
    DELETE FROM users WHERE id = ${userId}
    `
    await db.run(deleteQuesry)
    response.send("delete user successfull")
})

//==============================================
// REAL-TIME SOCKET.IO ENGINE start cheyyadaniki-- (main Real-Time Logic)
//==============================================

// online loo unna users id lanu track cheyyadaniki map() use chestam

const onlineUser = new Map()

// Socket.IO authontication Middleware Function (connect ayye tappudu JWT check chestundhi..)

io.use((socket, next) =>{
    const token = socket.handshake.auth.token
    if (!token) {
        return next(new Error('Authentication Error: Token missing'))
    }

    jwt.verify(token, 'SECRETE_KEY', (error, decoded) =>{
        if(error){
            return next(new Error('Authentication Error: Token missing'))
        }else{
            socket.user = decoded // socket ki user details link avthayee
            next()
        }
    })
})

io.on('connection', (socket) => {
    const userId = Number(socket.user.id)
    onlineUser.set(userId, socket.id)
    console.log(`User Online: ${socket.user.username} (Socket ID: ${socket.id})`)

    // 1. అందరికీ అప్‌డేటెడ్ ఆన్లైన్ యూజర్స్ IDs పంపడం
    io.emit('online_users', Array.from(onlineUser.keys()))

    // 2. Typing indicator పంపడం
    socket.on('typing', ({ receiver_id }) => {
        const receiverSocketId = onlineUser.get(Number(receiver_id))
        if (receiverSocketId) {
            io.to(receiverSocketId).emit('user_typing', { sender_id: userId })
        }
    })

    socket.on('stop_typing', ({ receiver_id }) => {
        const receiverSocketId = onlineUser.get(Number(receiver_id))
        if (receiverSocketId) {
            io.to(receiverSocketId).emit('user_stop_typing', { sender_id: userId })
        }
    })

    // 3. Message sending and receiving
    socket.on('send_message', async (data) => {
        try {
            const { receiver_id, content } = data
            const sender_id = Number(socket.user.id)
            const targetReceiverId = Number(receiver_id)

            if (!targetReceiverId || !content || !content.trim()) return

            const cleanContent = content.trim()

            const insertQuery = `
                INSERT INTO messages (sender_id, receiver_id, content)
                VALUES (?, ?, ?);
            `
            const result = await db.run(insertQuery, [
                sender_id,
                targetReceiverId,
                cleanContent
            ])

            const messagePayload = {
                id: result.lastID,
                sender_id,
                receiver_id: targetReceiverId,
                content: cleanContent,
                created_at: new Date().toISOString()
            }

            const receiverSocketId = onlineUser.get(targetReceiverId)
            if (receiverSocketId) {
                io.to(receiverSocketId).emit('receive_message', messagePayload)
            }

            socket.emit('message_sent', messagePayload)

        } catch (error) {
            console.log(`Socket Message Error: ${error.message}`)
        }
    })

    // 4. Handle user disconnect
    socket.on('disconnect', () => {
        if (onlineUser.get(userId) === socket.id) {
            onlineUser.delete(userId)
            io.emit('online_users', Array.from(onlineUser.keys()))
        }
        console.log(`User Disconnected: ${socket.user.username} (Socket ID: ${socket.id})`)
    })
})