# โปรเจกต์ระบบบันทึกข้อมูลสุขภาพ NCD (`asmo`)

โฟลเดอร์นี้รวมทุกไฟล์ที่ต้องใช้ไว้ครบชุดแล้ว โดยมีหน้าแรกเป็น **`asom.html`**

## วิธีเปิดใช้งานใน VS Code / Windows (ง่ายที่สุด)

1. เปิดโฟลเดอร์ **`asmo`** ใน VS Code
2. คัดลอกไฟล์ `.env.example` เป็น `.env` แล้วใส่ค่า:
   ```env
   SUPABASE_URL=https://xxxxxxxx.supabase.co
   SUPABASE_ANON_KEY=คีย์ของคุณ
   NURSE_PASSCODE=รหัสผ่านโซนพยาบาลที่คุณต้องการตั้ง
   ```
3. **ดับเบิลคลิกไฟล์ `start.bat`** (หรือพิมพ์ `.\start.bat` ใน Terminal)
   - ระบบจะข้ามปัญหา PowerShell บล็อก `npm` ให้อัตโนมัติ
   - ติดตั้งแพ็กเกจให้อัตโนมัติในครั้งแรก
4. เปิดเบราว์เซอร์ไปที่:
   - หน้าแรก อสม.: `http://localhost:3000/asom.html` (หรือ `http://localhost:3000`)
   - หน้าพยาบาล: `http://localhost:3000/nurse.html`
   - เช็กสถานะฐานข้อมูล: `http://localhost:3000/api/status`

## หรือพิมพ์คำสั่งเองใน Terminal

```bash
npm.cmd install
npm.cmd run dev
```

## คำสั่ง Build สำหรับขึ้นเซิร์ฟเวอร์

```bash
npm.cmd run build
npm.cmd start
```

> **สำคัญ:** ห้ามเปิดผ่าน Live Server (`:5500`) ให้เปิดผ่าน `http://localhost:3000/asom.html` เท่านั้น และไฟล์ `.env` จะไม่ถูกส่งขึ้น GitHub เพื่อความปลอดภัยของคีย์และรหัสผ่าน
