require("dotenv").config();
const express=require("express"), path=require("path"), bcrypt=require("bcryptjs"), jwt=require("jsonwebtoken"), helmet=require("helmet"), cors=require("cors"), rateLimit=require("express-rate-limit");
const {Pool}=require("pg");
const app=express();
// Render terminates HTTPS at its trusted reverse proxy. Trust one hop so client IPs
// are resolved correctly by express-rate-limit; never use unrestricted trust=true.
app.set("trust proxy",1);
const PORT=process.env.PORT||10000;
const pool=new Pool({connectionString:process.env.DATABASE_URL,ssl:process.env.DATABASE_URL?{rejectUnauthorized:false}:false});
app.use(helmet({contentSecurityPolicy:false}));
app.use(cors({origin:process.env.CLIENT_ORIGIN||true}));
app.use(express.json({limit:"1mb"}));
app.use("/api/auth",rateLimit({windowMs:15*60*1000,max:40,standardHeaders:true,legacyHeaders:false}));
app.use(express.static(path.join(__dirname,"public")));
const schema=`
CREATE TABLE IF NOT EXISTS users(id BIGSERIAL PRIMARY KEY,name VARCHAR(100) NOT NULL,email VARCHAR(180) UNIQUE NOT NULL,password_hash TEXT NOT NULL,role VARCHAR(20) NOT NULL CHECK(role IN ('fisher','buyer','admin')),phone VARCHAR(25),location VARCHAR(120),created_at TIMESTAMPTZ DEFAULT NOW());
CREATE TABLE IF NOT EXISTS fisher_profiles(user_id BIGINT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,boat_details TEXT,home_harbour VARCHAR(120),about TEXT);
CREATE TABLE IF NOT EXISTS fish_prices(id BIGSERIAL PRIMARY KEY,species VARCHAR(100) NOT NULL,market_location VARCHAR(120) NOT NULL,price_per_kg NUMERIC(10,2) NOT NULL CHECK(price_per_kg>0),unit VARCHAR(12) DEFAULT 'kg',source VARCHAR(180) DEFAULT 'Illustrative sample data',observed_at TIMESTAMPTZ DEFAULT NOW());
CREATE TABLE IF NOT EXISTS catch_listings(id BIGSERIAL PRIMARY KEY,fisher_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,species VARCHAR(100) NOT NULL,quantity_kg NUMERIC(10,2) NOT NULL CHECK(quantity_kg>0),price_per_kg NUMERIC(10,2),catch_date DATE NOT NULL,landing_location VARCHAR(120) NOT NULL,description TEXT,status VARCHAR(20) DEFAULT 'available' CHECK(status IN ('available','reserved','sold','removed')),created_at TIMESTAMPTZ DEFAULT NOW());
CREATE TABLE IF NOT EXISTS buyer_requests(id BIGSERIAL PRIMARY KEY,listing_id BIGINT NOT NULL REFERENCES catch_listings(id) ON DELETE CASCADE,buyer_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,fisher_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,quantity_kg NUMERIC(10,2) NOT NULL,message TEXT,status VARCHAR(20) DEFAULT 'pending' CHECK(status IN ('pending','accepted','declined','completed')),created_at TIMESTAMPTZ DEFAULT NOW(),UNIQUE(listing_id,buyer_id));
CREATE TABLE IF NOT EXISTS safety_alerts(id BIGSERIAL PRIMARY KEY,title VARCHAR(180) NOT NULL,message TEXT NOT NULL,severity VARCHAR(20) NOT NULL CHECK(severity IN ('info','advisory','warning','danger')),area VARCHAR(120) NOT NULL,source VARCHAR(180) DEFAULT 'Portal administrator',valid_until TIMESTAMPTZ,created_at TIMESTAMPTZ DEFAULT NOW());
CREATE INDEX IF NOT EXISTS listings_status_idx ON catch_listings(status,created_at DESC);
CREATE INDEX IF NOT EXISTS prices_species_location_idx ON fish_prices(species,market_location,observed_at DESC);
CREATE INDEX IF NOT EXISTS requests_fisher_idx ON buyer_requests(fisher_id,status);
CREATE INDEX IF NOT EXISTS requests_buyer_idx ON buyer_requests(buyer_id);
CREATE INDEX IF NOT EXISTS listings_fisher_idx ON catch_listings(fisher_id);
`;
async function init(){if(!process.env.DATABASE_URL){console.warn("DATABASE_URL missing; API database features unavailable");return;}await pool.query(schema);
 const count=await pool.query("SELECT COUNT(*)::int AS n FROM fish_prices");
 if(count.rows[0].n===0){const rows=[["Pomfret","Mumbai",850],["Indian Mackerel (Bangda)","Mumbai",240],["Sardine (Tarli)","Ratnagiri",180],["Prawns","Mumbai",620],["Seer Fish (Surmai)","Ratnagiri",780],["Bombay Duck (Bombil)","Mumbai",220],["Ribbon Fish","Goa",260],["Crab","Goa",480]];
 for(const r of rows) await pool.query("INSERT INTO fish_prices(species,market_location,price_per_kg,source) VALUES($1,$2,$3,'Illustrative sample — verify with local market')",r);
 }
 if(process.env.ADMIN_EMAIL&&process.env.ADMIN_PASSWORD){const e=process.env.ADMIN_EMAIL.toLowerCase();const found=await pool.query("SELECT id FROM users WHERE email=$1",[e]);if(!found.rowCount){const h=await bcrypt.hash(process.env.ADMIN_PASSWORD,12);await pool.query("INSERT INTO users(name,email,password_hash,role) VALUES('Portal Administrator',$1,$2,'admin')",[e,h]);}}
}
function auth(req,res,next){const token=(req.headers.authorization||"").replace(/^Bearer /,"");try{req.user=jwt.verify(token,process.env.JWT_SECRET);next();}catch{return res.status(401).json({error:"Please sign in to continue"});}}
function role(...roles){return(req,res,next)=>roles.includes(req.user.role)?next():res.status(403).json({error:"You do not have permission for this action"});}
function safeUser(u){return{id:u.id,name:u.name,email:u.email,role:u.role,phone:u.phone,location:u.location};}
app.get("/api/health",async(req,res)=>{try{await pool.query("SELECT 1");res.json({ok:true,database:"connected"});}catch(e){res.status(503).json({ok:false,database:"disconnected",message:"Database connection unavailable"});}});
app.post("/api/auth/register",async(req,res)=>{try{const {name,email,password,role:r,phone,location}=req.body;if(!name||!email||!password||!["fisher","buyer"].includes(r))return res.status(400).json({error:"Name, email, password and valid account type are required"});if(password.length<8)return res.status(400).json({error:"Password must contain at least 8 characters"});const hash=await bcrypt.hash(password,12);const q=await pool.query("INSERT INTO users(name,email,password_hash,role,phone,location) VALUES($1,$2,$3,$4,$5,$6) RETURNING *",[name.trim(),email.toLowerCase().trim(),hash,r,phone||null,location||null]);if(r==="fisher")await pool.query("INSERT INTO fisher_profiles(user_id,home_harbour) VALUES($1,$2)",[q.rows[0].id,location||null]);const u=safeUser(q.rows[0]);const token=jwt.sign(u,process.env.JWT_SECRET,{expiresIn:"7d"});res.status(201).json({token,user:u});}catch(e){res.status(e.code==="23505"?409:500).json({error:e.code==="23505"?"An account with this email already exists":"Registration failed"});}});
app.post("/api/auth/login",async(req,res)=>{try{const {email,password}=req.body;const q=await pool.query("SELECT * FROM users WHERE email=$1",[String(email||"").toLowerCase().trim()]);if(!q.rowCount||!await bcrypt.compare(password||"",q.rows[0].password_hash))return res.status(401).json({error:"Invalid email or password"});const u=safeUser(q.rows[0]);res.json({token:jwt.sign(u,process.env.JWT_SECRET,{expiresIn:"7d"}),user:u});}catch(e){res.status(500).json({error:"Login unavailable"});}});
app.get("/api/me",auth,(req,res)=>res.json({user:req.user}));

// Account profile: users can only read/update their own profile.
app.get("/api/profile",auth,async(req,res)=>{try{const q=await pool.query("SELECT u.id,u.name,u.email,u.role,u.phone,u.location,u.created_at,fp.boat_details,fp.home_harbour,fp.about FROM users u LEFT JOIN fisher_profiles fp ON fp.user_id=u.id WHERE u.id=$1",[req.user.id]);if(!q.rowCount)return res.status(404).json({error:"Profile not found"});res.json(q.rows[0]);}catch(e){res.status(500).json({error:"Could not load profile"});}});
app.patch("/api/profile",auth,async(req,res)=>{const {name,phone,location,boat_details,home_harbour,about}=req.body;if(!name||String(name).trim().length>100||String(phone||"").length>25||String(location||"").length>120)return res.status(400).json({error:"Enter a valid name, phone and location"});try{const q=await pool.query("UPDATE users SET name=$1,phone=$2,location=$3 WHERE id=$4 RETURNING id,name,email,role,phone,location,created_at",[String(name).trim(),phone||null,location||null,req.user.id]);if(req.user.role==="fisher")await pool.query("INSERT INTO fisher_profiles(user_id,boat_details,home_harbour,about) VALUES($1,$2,$3,$4) ON CONFLICT(user_id) DO UPDATE SET boat_details=EXCLUDED.boat_details,home_harbour=EXCLUDED.home_harbour,about=EXCLUDED.about",[req.user.id,boat_details||null,home_harbour||location||null,about||null]);res.json(q.rows[0]);}catch(e){res.status(500).json({error:"Could not update profile"});}});

app.get("/api/prices",async(req,res)=>{try{const {location,species}=req.query;const q=await pool.query("SELECT * FROM fish_prices WHERE ($1::text IS NULL OR market_location ILIKE '%'||$1||'%') AND ($2::text IS NULL OR species ILIKE '%'||$2||'%') ORDER BY observed_at DESC,species",[location||null,species||null]);res.json(q.rows);}catch(e){res.status(500).json({error:"Could not load fish prices"});}});

// Transparent market insights calculated only from prices entered into this portal.
// No missing values are predicted or presented as official market quotes.
app.get("/api/prices/insights",async(req,res)=>{try{const q=await pool.query("SELECT species,market_location,ROUND(AVG(price_per_kg),2) AS average_price,ROUND(MIN(price_per_kg),2) AS min_price,ROUND(MAX(price_per_kg),2) AS max_price,COUNT(*)::int AS records,MAX(observed_at) AS latest_update,ROUND(AVG(price_per_kg) FILTER (WHERE observed_at>=NOW()-INTERVAL '7 days'),2) AS recent_average,ROUND(AVG(price_per_kg) FILTER (WHERE observed_at>=NOW()-INTERVAL '14 days' AND observed_at<NOW()-INTERVAL '7 days'),2) AS previous_average FROM fish_prices WHERE observed_at>=NOW()-INTERVAL '14 days' GROUP BY species,market_location ORDER BY latest_update DESC LIMIT 30");const rows=q.rows.map(r=>({...r,change_percent:r.recent_average&&r.previous_average?Number((((Number(r.recent_average)-Number(r.previous_average))/Number(r.previous_average))*100).toFixed(1)):null,insight:r.recent_average&&r.previous_average?(Number(r.recent_average)>Number(r.previous_average)?"Recent portal entries are higher than the previous 7-day average.":Number(r.recent_average)<Number(r.previous_average)?"Recent portal entries are lower than the previous 7-day average.":"Recent portal entries are unchanged."):"Not enough 14-day history to calculate a trend."}));res.json({basis:"Portal price records only; not an official forecast or verified live quote.",items:rows,official_source:"https://fmpisnfdb.in/"});}catch(e){res.status(500).json({error:"Could not calculate market insights"});}});

app.post("/api/prices",auth,role("admin"),async(req,res)=>{const {species,market_location,price_per_kg,source}=req.body;if(!species||!market_location||!(Number(price_per_kg)>0))return res.status(400).json({error:"Valid species, market and price are required"});try{const q=await pool.query("INSERT INTO fish_prices(species,market_location,price_per_kg,source) VALUES($1,$2,$3,$4) RETURNING *",[species,market_location,price_per_kg,source||"Admin update"]);res.status(201).json(q.rows[0]);}catch(e){res.status(500).json({error:"Price update failed"});}});
app.patch("/api/prices/:id",auth,role("admin"),async(req,res)=>{const {species,market_location,price_per_kg,source}=req.body;if(!species||!market_location||!(Number(price_per_kg)>0))return res.status(400).json({error:"Valid species, market and price are required"});try{const q=await pool.query("UPDATE fish_prices SET species=$1,market_location=$2,price_per_kg=$3,source=$4,observed_at=NOW() WHERE id=$5 RETURNING *",[species,market_location,price_per_kg,source||"Admin verified market entry",req.params.id]);if(!q.rowCount)return res.status(404).json({error:"Price record not found"});res.json(q.rows[0]);}catch(e){res.status(500).json({error:"Price update failed"});}});
app.delete("/api/prices/:id",auth,role("admin"),async(req,res)=>{try{const q=await pool.query("DELETE FROM fish_prices WHERE id=$1 RETURNING id",[req.params.id]);if(!q.rowCount)return res.status(404).json({error:"Price record not found"});res.json({ok:true});}catch(e){res.status(500).json({error:"Price deletion failed"});}});
app.get("/api/listings",async(req,res)=>{try{const {species,location}=req.query;const q=await pool.query("SELECT l.*,u.name AS fisher_name,u.location AS fisher_location FROM catch_listings l JOIN users u ON u.id=l.fisher_id WHERE l.status='available' AND ($1::text IS NULL OR l.species ILIKE '%'||$1||'%') AND ($2::text IS NULL OR l.landing_location ILIKE '%'||$2||'%') ORDER BY l.created_at DESC",[species||null,location||null]);res.json(q.rows);}catch(e){res.status(500).json({error:"Could not load catch listings"});}});
app.post("/api/listings",auth,role("fisher"),async(req,res)=>{const {species,quantity_kg,price_per_kg,catch_date,landing_location,description}=req.body;if(!species||String(species).trim().length>100||!(Number(quantity_kg)>0)||Number(quantity_kg)>100000|| (price_per_kg!==undefined&&price_per_kg!==null&&price_per_kg!==""&&!(Number(price_per_kg)>0))||!catch_date||!landing_location||String(landing_location).trim().length>120)return res.status(400).json({error:"Enter a valid species, quantity, catch date, price and landing location"});try{const q=await pool.query("INSERT INTO catch_listings(fisher_id,species,quantity_kg,price_per_kg,catch_date,landing_location,description) VALUES($1,$2,$3,$4,$5,$6,$7) RETURNING *",[req.user.id,String(species).trim(),quantity_kg,price_per_kg||null,catch_date,String(landing_location).trim(),description||null]);res.status(201).json(q.rows[0]);}catch(e){res.status(500).json({error:"Could not create listing"});}});
app.put("/api/listings/:id",auth,role("fisher"),async(req,res)=>{const {species,quantity_kg,price_per_kg,catch_date,landing_location,description}=req.body;if(!species||String(species).trim().length>100||!(Number(quantity_kg)>0)||Number(quantity_kg)>100000||(price_per_kg!==undefined&&price_per_kg!==null&&price_per_kg!==""&&!(Number(price_per_kg)>0))||!catch_date||!landing_location||String(landing_location).trim().length>120)return res.status(400).json({error:"Enter a valid species, quantity, catch date, price and landing location"});try{const active=await pool.query("SELECT COUNT(*)::int AS n FROM buyer_requests WHERE listing_id=$1 AND status IN ('pending','accepted')",[req.params.id]);if(active.rows[0].n>0)return res.status(409).json({error:"This listing cannot be edited while a buyer request is pending or accepted. You can edit it after the buyer marks the request completed or the request is declined."});const q=await pool.query("UPDATE catch_listings SET species=$1,quantity_kg=$2,price_per_kg=$3,catch_date=$4,landing_location=$5,description=$6,status='available' WHERE id=$7 AND fisher_id=$8 AND status IN ('available','removed','sold') RETURNING *",[String(species).trim(),quantity_kg,price_per_kg||null,catch_date,String(landing_location).trim(),description||null,req.params.id,req.user.id]);if(!q.rowCount)return res.status(404).json({error:"Available listing not found or not yours"});res.json(q.rows[0]);}catch(e){res.status(500).json({error:"Could not update listing"});}});
app.delete("/api/listings/:id",auth,role("fisher"),async(req,res)=>{try{const pending=await pool.query("SELECT COUNT(*)::int AS n FROM buyer_requests WHERE listing_id=$1 AND status IN ('pending','accepted')",[req.params.id]);if(pending.rows[0].n>0)return res.status(409).json({error:"This listing has pending or accepted buyer requests. Resolve them before deleting it."});const q=await pool.query("UPDATE catch_listings SET status='removed' WHERE id=$1 AND fisher_id=$2 AND status IN ('available','removed','sold') RETURNING id",[req.params.id,req.user.id]);if(!q.rowCount)return res.status(404).json({error:"Available listing not found or not yours"});res.json({ok:true});}catch(e){res.status(500).json({error:"Could not delete listing"});}});
app.patch("/api/listings/:id",auth,async(req,res)=>{const allowed=["available","reserved","sold","removed"];if(!allowed.includes(req.body.status))return res.status(400).json({error:"Invalid listing status"});try{const q=await pool.query("UPDATE catch_listings SET status=$1 WHERE id=$2 AND ($3='admin' OR fisher_id=$4) RETURNING *",[req.body.status,req.params.id,req.user.role,req.user.id]);if(!q.rowCount)return res.status(404).json({error:"Listing not found or not yours"});res.json(q.rows[0]);}catch(e){res.status(400).json({error:"Invalid listing update"});}});
app.get("/api/requests",auth,async(req,res)=>{const isAdmin=req.user.role==="admin";const col=req.user.role==="buyer"?"buyer_id":"fisher_id";try{const q=await pool.query("SELECT r.*,l.species,l.landing_location,CASE WHEN $2::boolean THEN f.name||' (fisher) / '||b.name||' (buyer)' WHEN r.buyer_id=$1 THEN f.name ELSE b.name END AS contact_name,CASE WHEN NOT $2::boolean AND r.status IN ('accepted','completed') THEN CASE WHEN r.buyer_id=$1 THEN f.phone ELSE b.phone END ELSE NULL END AS contact_phone FROM buyer_requests r JOIN catch_listings l ON l.id=r.listing_id JOIN users f ON f.id=r.fisher_id JOIN users b ON b.id=r.buyer_id WHERE ($2::boolean OR r."+col+"=$1) ORDER BY r.created_at DESC",[req.user.id,isAdmin]);res.json(q.rows);}catch(e){res.status(500).json({error:"Could not load requests"});}});
app.post("/api/requests",auth,role("buyer"),async(req,res)=>{const {listing_id,quantity_kg,message}=req.body;try{const l=await pool.query("SELECT * FROM catch_listings WHERE id=$1 AND status='available'",[listing_id]);if(!l.rowCount)return res.status(404).json({error:"Listing is no longer available"});if(String(l.rows[0].fisher_id)===String(req.user.id))return res.status(403).json({error:"You cannot request your own listing"});if(!(Number(quantity_kg)>0)||Number(quantity_kg)>Number(l.rows[0].quantity_kg))return res.status(400).json({error:"Enter a quantity within the available catch"});const q=await pool.query("INSERT INTO buyer_requests(listing_id,buyer_id,fisher_id,quantity_kg,message) VALUES($1,$2,$3,$4,$5) RETURNING *",[listing_id,req.user.id,l.rows[0].fisher_id,quantity_kg,message||null]);res.status(201).json(q.rows[0]);}catch(e){res.status(e.code==="23505"?409:500).json({error:e.code==="23505"?"You have already requested this listing":"Could not send request"});}});
app.patch("/api/requests/:id",auth,async(req,res)=>{const next=req.body.status;if(!["accepted","declined","completed"].includes(next))return res.status(400).json({error:"Invalid status"});try{const q=await pool.query("UPDATE buyer_requests SET status=$1 WHERE id=$2 AND ((fisher_id=$3 AND status='pending' AND $1 IN ('accepted','declined')) OR (buyer_id=$3 AND status='accepted' AND $1='completed') OR $4='admin') RETURNING *",[next,req.params.id,req.user.id,req.user.role]);if(!q.rowCount)return res.status(404).json({error:"Request not found or this status change is not permitted"});res.json(q.rows[0]);}catch(e){res.status(500).json({error:"Could not update request"});}});
app.get("/api/alerts",async(req,res)=>{try{const q=await pool.query("SELECT * FROM safety_alerts WHERE valid_until IS NULL OR valid_until>NOW() ORDER BY CASE severity WHEN 'danger' THEN 1 WHEN 'warning' THEN 2 WHEN 'advisory' THEN 3 ELSE 4 END,created_at DESC");res.json(q.rows);}catch(e){res.status(500).json({error:"Could not load safety alerts"});}});
app.post("/api/alerts",auth,role("admin"),async(req,res)=>{const {title,message,severity,area,source,valid_until}=req.body;if(!title||!message||!area||!["info","advisory","warning","danger"].includes(severity))return res.status(400).json({error:"Complete alert details are required"});try{const q=await pool.query("INSERT INTO safety_alerts(title,message,severity,area,source,valid_until) VALUES($1,$2,$3,$4,$5,$6) RETURNING *",[title,message,severity,area,source||"Portal administrator",valid_until||null]);res.status(201).json(q.rows[0]);}catch(e){res.status(500).json({error:"Could not publish alert"});}});

// Admin alert maintenance.
app.patch("/api/alerts/:id",auth,role("admin"),async(req,res)=>{const {title,message,severity,area,source,valid_until}=req.body;if(!title||!message||!area||!["info","advisory","warning","danger"].includes(severity))return res.status(400).json({error:"Complete alert details are required"});try{const q=await pool.query("UPDATE safety_alerts SET title=$1,message=$2,severity=$3,area=$4,source=$5,valid_until=$6 WHERE id=$7 RETURNING *",[title,message,severity,area,source||"Portal administrator",valid_until||null,req.params.id]);if(!q.rowCount)return res.status(404).json({error:"Alert not found"});res.json(q.rows[0]);}catch(e){res.status(500).json({error:"Could not update alert"});}});
app.delete("/api/alerts/:id",auth,role("admin"),async(req,res)=>{try{const q=await pool.query("DELETE FROM safety_alerts WHERE id=$1 RETURNING id",[req.params.id]);if(!q.rowCount)return res.status(404).json({error:"Alert not found"});res.json({ok:true});}catch(e){res.status(500).json({error:"Could not delete alert"});}});

const weatherCache = new Map();
app.get("/api/weather",async(req,res)=>{
  let lat=Number(req.query.lat),lon=Number(req.query.lon),place=null;
  const getJson=async(url,label)=>{
    const response=await fetch(url,{signal:AbortSignal.timeout(18000),headers:{"Accept":"application/json"}});
    const raw=await response.text();let data={};
    try{data=raw?JSON.parse(raw):{};}catch{throw new Error(label+" returned an unreadable response (HTTP "+response.status+")");}
    if(!response.ok||data.error)throw new Error(label+" failed (HTTP "+response.status+"): "+(data.error?.message||data.reason||data.message||response.statusText||"upstream error"));
    return data;
  };
  try{
    if(req.query.location){
      const name=String(req.query.location).trim();
      if(name.length<2||name.length>100)return res.status(400).json({error:"Enter a valid coastal town, harbour or place name."});
      const gu=new URL("https://geocoding-api.open-meteo.com/v1/search");
      gu.search=new URLSearchParams({name,count:"10",language:"en",format:"json",countryCode:"IN"}).toString();
      const gd=await getJson(gu,"Location search");
      const matches=(gd.results||[]).filter(x=>Number.isFinite(x.latitude)&&Number.isFinite(x.longitude));
      if(!matches.length)return res.status(404).json({error:"Location not found in India. Try Ratnagiri, Mumbai, Veraval, Kochi or Chennai."});
      const requested=name.toLowerCase();
      const coastal=matches.find(x=>String(x.name||"").toLowerCase()===requested)||matches[0];
      lat=coastal.latitude;lon=coastal.longitude;
      place={name:coastal.name,admin1:coastal.admin1||"",country:coastal.country||"India",latitude:lat,longitude:lon};
    }
    if(!Number.isFinite(lat)||!Number.isFinite(lon)||Math.abs(lat)>90||Math.abs(lon)>180)return res.status(400).json({error:"Enter a valid Indian coastal location or coordinates."});
    const cacheKey=lat.toFixed(3)+","+lon.toFixed(3);
    const cached=weatherCache.get(cacheKey);
    if(cached&&Date.now()-cached.savedAt<10*60*1000)return res.json({...cached.data,cached:true});
    const mu=new URL("https://marine-api.open-meteo.com/v1/marine");
    mu.search=new URLSearchParams({latitude:String(lat),longitude:String(lon),current:"wave_height,wave_direction,wave_period,sea_surface_temperature,ocean_current_velocity,ocean_current_direction",hourly:"wave_height,wave_period,swell_wave_height,wind_wave_height",forecast_days:"3",timezone:"auto",cell_selection:"sea"}).toString();
    const wu=new URL("https://api.open-meteo.com/v1/forecast");
    wu.search=new URLSearchParams({latitude:String(lat),longitude:String(lon),current:"temperature_2m,relative_humidity_2m,wind_speed_10m,wind_direction_10m,wind_gusts_10m,precipitation,weather_code,pressure_msl",hourly:"wind_speed_10m,wind_gusts_10m,precipitation_probability,visibility",forecast_days:"3",timezone:"auto",wind_speed_unit:"kmh"}).toString();
    const [mr,wr]=await Promise.allSettled([getJson(mu,"Marine forecast"),getJson(wu,"Weather forecast")]);
    let marine=mr.status==="fulfilled"?mr.value:null;
    let weather=wr.status==="fulfilled"?wr.value:null;
    let marineSource=marine?"Open-Meteo":null,weatherSource=weather?"Open-Meteo":null;
    const fallbackKey=process.env.WEATHERAPI_KEY;
    if((!marine||!weather)&&fallbackKey){
      const q=lat+","+lon;
      const params=new URLSearchParams({key:fallbackKey,q,days:"3"});
      const fallbackTasks=[];
      if(!weather){
        const url=new URL("https://api.weatherapi.com/v1/forecast.json");url.search=params.toString();
        fallbackTasks.push(getJson(url,"WeatherAPI forecast").then(data=>{
          const hours=(data.forecast?.forecastday||[]).flatMap(day=>day.hour||[]);
          const current=data.current||hours[0]||{};
          return {
            current:{time:current.last_updated||current.time||null,temperature_2m:current.temp_c??null,relative_humidity_2m:current.humidity??null,wind_speed_10m:current.wind_kph??null,wind_direction_10m:current.wind_degree??null,wind_gusts_10m:current.gust_kph??null,precipitation:current.precip_mm??null,pressure_msl:current.pressure_mb??null,visibility:current.vis_km==null?null:current.vis_km*1000},
            hourly:{time:hours.map(h=>h.time),wind_speed_10m:hours.map(h=>h.wind_kph),wind_gusts_10m:hours.map(h=>h.gust_kph),precipitation_probability:hours.map(h=>h.chance_of_rain),visibility:hours.map(h=>h.vis_km==null?null:h.vis_km*1000)}
          };
        }).then(data=>({kind:"weather",data})).catch(error=>({kind:"weather",error})));
      }
      if(!marine){
        const url=new URL("https://api.weatherapi.com/v1/marine.json");url.search=new URLSearchParams({key:fallbackKey,q,days:"3"}).toString();
        fallbackTasks.push(getJson(url,"WeatherAPI marine").then(data=>{
          const days=data.forecast?.forecastday||[];
          const hours=days.flatMap(day=>day.hour||[]);
          const first=hours[0]||{};
          return {
            current:{time:first.time||null,wave_height:first.sig_ht_mt??null,wave_direction:first.swell_dir??null,wave_period:first.swell_period_secs??null,sea_surface_temperature:first.water_temp_c??null,ocean_current_velocity:null,ocean_current_direction:null},
            hourly:{time:hours.map(h=>h.time),wave_height:hours.map(h=>h.sig_ht_mt),wave_period:hours.map(h=>h.swell_period_secs),swell_wave_height:hours.map(h=>h.swell_ht_mt),wind_wave_height:hours.map(h=>h.wind_wave_height??null)}
          };
        }).then(data=>({kind:"marine",data})).catch(error=>({kind:"marine",error})));
      }
      const fallbackResults=await Promise.all(fallbackTasks);
      for(const result of fallbackResults){
        if(result.error){console.error("WeatherAPI "+result.kind+" fallback failed:",result.error.message);continue;}
        if(result.kind==="weather"){weather=result.data;weatherSource="WeatherAPI.com";}
        if(result.kind==="marine"){marine=result.data;marineSource="WeatherAPI.com";}
      }
    }
    if(!marine&&!weather){
      const reason=[mr.status==="rejected"?mr.reason?.message:null,wr.status==="rejected"?wr.reason?.message:null].filter(Boolean).join("; ");
      console.error("Weather API providers failed:",reason||"No provider returned data");
      return res.status(502).json({error:"Live sea and weather providers could not return data. Please retry later.",detail:reason||"Check provider quota and configuration."});
    }
    if(!marine)console.error("Marine data unavailable:",mr.status==="rejected"?mr.reason?.message:"Open-Meteo returned no data");
    if(!weather)console.error("Weather data unavailable:",wr.status==="rejected"?wr.reason?.message:"Open-Meteo returned no data");
    const data={place,coordinates:{latitude:lat,longitude:lon},marine,weather,availability:{marine:!!marine,weather:!!weather},errors:{marine:marine?null:"Marine forecast unavailable from configured providers",weather:weather?null:"Weather forecast unavailable from configured providers"},source:[marineSource,weatherSource].filter(Boolean).join(" + "),providers:{marine:marineSource,weather:weatherSource},analysis:{type:"automated rule-based interpretation",note:"This is an automated interpretation of forecast data, not an AI-generated prediction or official fishing clearance."},note:"Forecast information is not an official fishing clearance. Follow IMD, INCOIS, local port and Coast Guard advisories."};
    weatherCache.set(cacheKey,{savedAt:Date.now(),data});
    if(weatherCache.size>200){const oldest=weatherCache.keys().next().value;weatherCache.delete(oldest);}
    res.json(data);
  }catch(e){console.error("Weather lookup failed:",e.stack||e.message||e);res.status(502).json({error:"Could not load live data for this location. Check the spelling or try a nearby coastal town.",detail:e.message});}
});
app.get("/api/admin/summary",auth,role("admin"),async(req,res)=>{try{const q=await pool.query("SELECT (SELECT COUNT(*) FROM users WHERE role='fisher')::int fishers,(SELECT COUNT(*) FROM users WHERE role='buyer')::int buyers,(SELECT COUNT(*) FROM catch_listings)::int listings,(SELECT COUNT(*) FROM buyer_requests)::int requests,(SELECT COUNT(*) FROM safety_alerts WHERE valid_until IS NULL OR valid_until>NOW())::int active_alerts");res.json(q.rows[0]);}catch(e){res.status(500).json({error:"Could not load admin summary"});}});
app.get("/api/admin/users",auth,role("admin"),async(req,res)=>{try{const q=await pool.query("SELECT id,name,email,role,phone,location,created_at FROM users ORDER BY created_at DESC LIMIT 250");res.json(q.rows);}catch(e){res.status(500).json({error:"Could not load community members"});}});
app.use((err,req,res,next)=>{console.error(err);res.status(500).json({error:"Unexpected server error"});});
app.get("*",(req,res)=>res.sendFile(path.join(__dirname,"public","index.html")));
init().then(()=>app.listen(PORT,"0.0.0.0",()=>console.log("Fisher portal listening on "+PORT))).catch(e=>{console.error("Database initialization failed",e);process.exit(1);});
