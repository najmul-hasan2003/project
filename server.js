require('dotenv').config();
const express = require('express');
const cors = require('cors');
const mongoose = require('mongoose');
const bcrypt = require('bcrypt');
const jwt = require('jsonwebtoken');

const app = express();
app.use(cors());
app.use(express.json());

mongoose.connect(process.env.MONGO_URI, {
  useNewUrlParser:true, useUnifiedTopology:true
}).then(()=>console.log("MongoDB connected"))
.catch(err=>console.error(err));

// ---------------------------
// Schemas
// ---------------------------
const userSchema = new mongoose.Schema({
  name:String,
  email:{ type:String, unique:true },
  password:String
});
const User = mongoose.model("User", userSchema);

const numberSchema = new mongoose.Schema({
  userId:{ type: mongoose.Schema.Types.ObjectId, ref:"User" },
  number:String,
  calls:Number,
  revenue:Number,
  lastUsed:Date
});
const NumberData = mongoose.model("NumberData", numberSchema);

// ---------------------------
// JWT Middleware
// ---------------------------
const verifyToken = (req,res,next)=>{
  const authHeader = req.headers["authorization"];
  if(!authHeader) return res.status(401).json({ success:false, message:"No token" });
  const token = authHeader.split(" ")[1];
  if(!token) return res.status(401).json({ success:false, message:"No token" });

  jwt.verify(token, process.env.JWT_SECRET, (err,user)=>{
    if(err) return res.status(403).json({ success:false, message:"Invalid token" });
    req.userId = user.id;
    next();
  });
};

// ---------------------------
// Signup
// ---------------------------
app.post("/api/signup", async (req,res)=>{
  const { name, email, password } = req.body;
  try{
    const existing = await User.findOne({ email });
    if(existing) return res.json({ success:false, message:"Email already exists" });
    const hash = await bcrypt.hash(password,10);
    const newUser = new User({ name, email, password:hash });
    await newUser.save();
    res.json({ success:true });
  }catch(err){
    console.error(err);
    res.json({ success:false, message:"Server error" });
  }
});

// ---------------------------
// Login
// ---------------------------
app.post("/api/login", async (req,res)=>{
  const { email, password } = req.body;
  try{
    const user = await User.findOne({ email });
    if(!user) return res.json({ success:false, message:"Invalid credentials" });

    const match = await bcrypt.compare(password, user.password);
    if(!match) return res.json({ success:false, message:"Invalid credentials" });

    const token = jwt.sign({ id:user._id }, process.env.JWT_SECRET, { expiresIn:"7d" });
    res.json({ success:true, token });
  }catch(err){
    console.error(err);
    res.json({ success:false, message:"Server error" });
  }
});

// ---------------------------
// Dashboard API
// ---------------------------
app.get("/api/dashboard", verifyToken, async (req,res)=>{
  try{
    const user = await User.findById(req.userId).select("-password");
    if(!user) return res.json({ success:false, message:"User not found" });

    const numbers = await NumberData.find({ userId:req.userId }).sort({ lastUsed:-1 });

    const stats = {
      totalNumbers:numbers.length,
      totalCalls:numbers.reduce((acc,n)=>acc+n.calls,0),
      totalEarnings:numbers.reduce((acc,n)=>acc+n.revenue,0)
    };

    const recent = numbers.slice(0,5).map(n=>({
      _id:n._id,
      date:n.lastUsed? n.lastUsed.toISOString().slice(0,10):"",
      number:n.number,
      calls:n.calls,
      revenue:n.revenue
    }));

    res.json({ success:true, user, stats, recent });
  }catch(err){
    console.error(err);
    res.json({ success:false, message:"Server error" });
  }
});

// ---------------------------
// Numbers CRUD API
// ---------------------------

// Add Number
app.post("/api/numbers", verifyToken, async (req,res)=>{
  const { number } = req.body;
  if(!number) return res.json({ success:false, message:"Number required" });
  try{
    const newNumber = new NumberData({
      userId:req.userId, number, calls:0, revenue:0, lastUsed:new Date()
    });
    await newNumber.save();
    res.json({ success:true, number:newNumber });
  }catch(err){ console.error(err); res.json({ success:false, message:"Server error" }); }
});

// Update Number
app.put("/api/numbers/:id", verifyToken, async (req,res)=>{
  const { calls, revenue } = req.body;
  try{
    const number = await NumberData.findOne({ _id:req.params.id, userId:req.userId });
    if(!number) return res.json({ success:false, message:"Number not found" });
    if(calls!==undefined) number.calls=calls;
    if(revenue!==undefined) number.revenue=revenue;
    number.lastUsed=new Date();
    await number.save();
    res.json({ success:true, number });
  }catch(err){ console.error(err); res.json({ success:false, message:"Server error" }); }
});

// Delete Number
app.delete("/api/numbers/:id", verifyToken, async (req,res)=>{
  try{
    const number = await NumberData.findOneAndDelete({ _id:req.params.id, userId:req.userId });
    if(!number) return res.json({ success:false, message:"Number not found" });
    res.json({ success:true });
  }catch(err){ console.error(err); res.json({ success:false, message:"Server error" }); }
});

// ---------------------------
// Start Server
// ---------------------------
const PORT = process.env.PORT || 5000;
app.listen(PORT, ()=>console.log(`Server running on port ${PORT}`));