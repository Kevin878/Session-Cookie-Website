import express from "express";
import bodyParser from "body-parser";
import pg from "pg";
import bcrypt from "bcrypt";
import passport from "passport";
import { Strategy } from "passport-local";
import session from "express-session";
import env from "dotenv";

const app = express();
const port = 3000;
const saltRounds = 10;
env.config() //載入.env檔案，讓我們可以讀到enviorment variable

app.use( //創建Session將請求的Cookie解讀並得到Session id
  session({
    secret: process.env.SESSION_SECRET, //將Session ID 加密
    resave: false,
    saveUninitialized: false,
    cookie: {
      maxAge: 1000 * 60 * 60 * 24 //將session的過期時間設定成一天，如果登出的話session會自動過期
    }
  })
);
app.use(bodyParser.urlencoded({ extended: true }));
app.use(express.static("public"));

app.use(passport.initialize());
app.use(passport.session()); //綁定passport跟session，讓passport可以解讀session

const db = new pg.Client({
  user: process.env.DB_USER,
  host: process.env.DB_HOST,
  database: process.env.DB,
  password: process.env.DB_PASSWORD,
  port: process.env.DB_PORT,
});
db.connect();

app.get("/", (req, res) => {
  res.render("home.ejs");
});

app.get("/login", (req, res) => {
  res.render("login.ejs");
});

app.get("/register", (req, res) => {
  res.render("register.ejs");
});

app.get("/logout", (req, res) => {
  req.logout(function (err) {
    if (err) {
      return next(err);
    }
    res.redirect("/");
  });
});

app.get("/secrets", (req, res) => {
  if (req.isAuthenticated()) { //確認user的登入紀錄是否存在
    res.render("secrets.ejs");
  } else {
    res.redirect("/login");
  }
});

app.post(
  "/login",
  passport.authenticate("local", { //傳送sessionID（cookie）並導覽使用者到頁面
    successRedirect: "/secrets", //如果登入成功的話，導覽到secrets頁面
    failureRedirect: "/login", //如果登入失敗的話，導覽到login頁面
  })
);

app.post("/register", async (req, res) => {
  const email = req.body.username;
  const password = req.body.password;

  try {
    const checkResult = await db.query("SELECT * FROM level3.users WHERE email = $1", [
      email,
    ]);

    if (checkResult.rows.length > 0) {
      res.redirect("/login");
    } else {
      bcrypt.hash(password, saltRounds, async (err, hash) => {
        if (err) {
          console.error("Error hashing password:", err);
        } else {
          const result = await db.query(
            "INSERT INTO level3.users (email, password) VALUES ($1, $2) RETURNING *",
            [email, hash]
          );
          const user = result.rows[0];
          req.login(user, (err) => { //直接將使用者資料存入Session並返回Cookie
            console.log("success");
            res.redirect("/secrets");
          });
        }
      });
    }
  } catch (err) {
    console.log(err);
  }
});

passport.use(
  new Strategy(async function verify(username, password, cb) {
    try {
      const result = await db.query("SELECT * FROM level3.users WHERE email = $1 ", [
        username,
      ]);
      if (result.rows.length > 0) {
        const user = result.rows[0];
        const storedHashedPassword = user.password;
        bcrypt.compare(password, storedHashedPassword, (err, valid) => {
          if (err) {
            //Error with password check
            console.error("Error comparing passwords:", err);
            return cb(err);
          } else {
            if (valid) {
              //Passed password check
              return cb(null, user);
            } else {
              //Did not pass password check
              return cb(null, false);
            }
          }
        });
      } else {
        return cb("User not found");
      }
    } catch (err) {
      console.log(err);
    }
  })
);

passport.serializeUser((user, cb) => {
  cb(null, user); //寫入user的資料進入session裡面
});

passport.deserializeUser((user, cb) => {
  cb(null, user); //從session讀取user的資料
});

app.listen(port, () => {
  console.log(`Server running on port ${port}`);
});


//步驟：
//使用者註冊：伺服器建立Session -> 加密使用者密碼 -> 將UserData存入Session -> 傳送Cookie(主體是Session id) + 呈現Secret頁面
//使用者登入：伺服器建立Session -> 確認使用者密碼 -> 將UserData存入Session -> 傳送Cookie(主體是Session id) + 呈現Secret頁面
//使用者進入Secrets頁面：伺服器解讀Session ID -> 查詢該Session是否過期 -> 沒有過期的話呈現Secret頁面，過期的話重新返回登入介面