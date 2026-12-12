
const express = require('express');
const crypto = require('crypto');

const app = express();
const PORT = 3000;

app.use(express.json());


// ==============================
// 1. MODELS
// ==============================

// Liste des utilisateurs
const utilisateurs = [];

// Liste des tokens
const sessions = new Map();

// Liste des créneaux prédéfinis
const creneaux = [
    { id: 1, date: "2026-12-15", heure: "09:00", reserved: false, userId: null },
    { id: 2, date: "2026-12-15", heure: "10:00", reserved: false, userId: null },
    { id: 3, date: "2026-12-15", heure: "11:00", reserved: false, userId: null },
    { id: 4, date: "2026-12-16", heure: "09:00", reserved: false, userId: null },
    { id: 5, date: "2026-12-16", heure: "10:00", reserved: false, userId: null }
];


// ==============================
// 2. CONTROLLERS
// ==============================

// Créer un compte utilisateur
function register(req, res) {

    const { nom, email, password } = req.body;

    if (!nom || !email || !password) {
        return res.status(400).json({
            message: "Tous les champs sont obligatoires"
        });
    }

    const emailRegex = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

    if (!emailRegex.test(email)) {
        return res.status(400).json({
            message: "Email invalide"
        });
    }

    if (typeof password !== 'string' || password.length < 6) {
        return res.status(400).json({
            message: "Le mot de passe doit contenir au moins 6 caractères"
        });
    }

    const utilisateurExiste = utilisateurs.find(
        utilisateur => utilisateur.email === email
    );

    if (utilisateurExiste) {
        return res.status(409).json({
            message: "Cet email existe déjà"
        });
    }

    const salt = crypto.randomBytes(16).toString('hex');

    const passwordHash = crypto.scryptSync(password, salt, 64).toString('hex');

    const utilisateur = {
        id: utilisateurs.length + 1,
        nom,
        email,
        salt,
        passwordHash
    };

    utilisateurs.push(utilisateur);

    return res.status(201).json({
        message: "Compte créé avec succès",
        utilisateur: {
            id: utilisateur.id,
            nom: utilisateur.nom,
            email: utilisateur.email
        }
    });
}


// Se connecter
function login(req, res) {

    const { email, password } = req.body;

    if (!email || !password) {
        return res.status(400).json({
            message: "Email et mot de passe obligatoires"
        });
    }

    const utilisateur = utilisateurs.find(
        utilisateur => utilisateur.email === email
    );

    if (!utilisateur) {
        return res.status(401).json({
            message: "Email ou mot de passe incorrect"
        });
    }

    const hash = crypto.scryptSync(password, utilisateur.salt, 64);

    const passwordCorrect = crypto.timingSafeEqual(
        hash,
        Buffer.from(utilisateur.passwordHash, 'hex')
    );

    if (!passwordCorrect) {
        return res.status(401).json({
            message: "Email ou mot de passe incorrect"
        });
    }

    const token = crypto.randomBytes(32).toString('hex');

    sessions.set(token, utilisateur.id);

    return res.status(200).json({
        message: "Connexion réussie",
        token
    });
}


// Consulter tous les créneaux
function getAllCreneaux(req, res) {

    return res.status(200).json(creneaux);

}


// Consulter un créneau par ID
function getCreneauByID(req, res) {

    const creneau = creneaux.find(
        creneau => creneau.id == req.params.id
    );

    if (creneau) {

        return res.status(200).json(creneau);

    } else {

        return res.status(404).json({
            message: "Créneau introuvable"
        });

    }
}


// Réserver un créneau
function reserverCreneau(req, res) {

    const creneau = creneaux.find(
        creneau => creneau.id == req.params.id
    );

    if (!creneau) {
        return res.status(404).json({
            message: "Créneau introuvable"
        });
    }

    if (creneau.reserved) {
        return res.status(409).json({
            message: "Ce créneau est déjà réservé"
        });
    }

    creneau.reserved = true;
    creneau.userId = req.userId;

    return res.status(201).json({
        message: "Réservation effectuée avec succès",
        reservation: {
            id: creneau.id,
            date: creneau.date,
            heure: creneau.heure,
            userId: creneau.userId
        }
    });
}


// ==============================
// 3. MIDDLEWARE
// ==============================

function verifierToken(req, res, next) {

    const authHeader = req.headers.authorization;

    if (!authHeader) {
        return res.status(401).json({
            message: "Authentification obligatoire"
        });
    }

    const parts = authHeader.split(' ');

    if (parts.length !== 2 || parts[0] !== 'Bearer') {
        return res.status(401).json({
            message: "Format du token invalide"
        });
    }

    const token = parts[1];

    const userId = sessions.get(token);

    if (!userId) {
        return res.status(401).json({
            message: "Token invalide"
        });
    }

    req.userId = userId;

    next();
}


// ==============================
// 4. ROUTES
// ==============================

// Route principale
app.get('/', (req, res) => {

    res.send("API de réservation de créneaux horaires");

});


// Routes authentification
app.post('/register', register);

app.post('/login', login);


// Routes créneaux (authentification obligatoire)
app.get('/creneaux', verifierToken, getAllCreneaux);

app.get('/creneaux/:id', verifierToken, getCreneauByID);

app.post('/creneaux/:id/reserver', verifierToken, reserverCreneau);


// Démarrer le serveur
app.listen(PORT, () => {

    console.log(`Serveur démarré sur http://localhost:${PORT}`);

});
