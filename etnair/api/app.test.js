process.env.JWT_SECRET = "secret-de-test-uniquement";

const request = require("supertest");
const jwt = require("jsonwebtoken");
const app = require("./app");

describe("API", () => {
  const email = `test-${Date.now()}@example.com`;
  const password = "MotDePasseTest123!";

  let userId;
  let token;

  test("crée un utilisateur", async () => {
    const response = await request(app)
      .post("/auth/register")
      .send({
        nom_utilisateur: `test-${Date.now()}`,
        mail_utilisateur: email,
        mot_de_passe: password,
      });

    expect(response.statusCode).toBe(201);

    userId = response.body.id_user || response.body.id;
    expect(userId).toBeDefined();

    expect(response.body.mot_de_passe).toBeUndefined();
    expect(response.body.password).toBeUndefined();
  });

  test("refuse un email invalide", async () => {
    const response = await request(app)
      .post("/auth/register")
      .send({
        nom_utilisateur: `test-${Date.now()}`,
        mail_utilisateur: "pas-un-email",
        mot_de_passe: password,
      });

    expect(response.statusCode).toBe(400);
  });

  test("connecte l’utilisateur et renvoie un JWT", async () => {
    const response = await request(app)
      .post("/auth/login")
      .send({
        mail_utilisateur: email,
        mot_de_passe: password,
      });

    expect(response.statusCode).toBe(200);
    expect(response.body.token).toBeDefined();

    token = response.body.token;
  });

  test("refuse une connexion avec un mauvais mot de passe", async () => {
    const response = await request(app)
      .post("/auth/login")
      .send({
        mail_utilisateur: email,
        mot_de_passe: "mauvais-mot-de-passe",
      });

    expect(response.statusCode).toBe(401);
  });

  test("refuse la création d’une annonce sans JWT", async () => {
    const response = await request(app)
      .post("/annonces")
      .send({
        titre: "Annonce de test",
        description: "Description de test",
      });

    expect(response.statusCode).toBe(401);
  });

  test("crée puis récupère une annonce avec un JWT valide", async () => {
    expect(token).toBeDefined();

    const creation = await request(app)
      .post("/annonces")
      .set("Authorization", `Bearer ${token}`)
      .send({
        titre: "Annonce de test",
        description: "Description de test",
      });

    expect(creation.statusCode).toBe(201);

    const annonceId = creation.body.id_annonce || creation.body.id;
    expect(annonceId).toBeDefined();

    const lecture = await request(app).get(`/annonces/${annonceId}`);

    expect(lecture.statusCode).toBe(200);
  });

  test("refuse un JWT expiré pour une route protégée", async () => {
    const expiredToken = jwt.sign(
      {
        id_user: userId,
        type_utilisateur: "utilisateur",
      },
      process.env.JWT_SECRET,
      { expiresIn: -1 }
    );

    const response = await request(app)
      .post("/annonces")
      .set("Authorization", `Bearer ${expiredToken}`)
      .send({
        titre: "Annonce expirée",
        description: "Test",
      });

    expect(response.statusCode).toBe(401);
  });
});
