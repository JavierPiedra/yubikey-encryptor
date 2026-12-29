"""Draw the app's original macOS icon and its required iconset sizes."""
from pathlib import Path
import subprocess
from PIL import Image, ImageDraw, ImageFilter, ImageOps

N = 1024
out = Path(__file__).resolve().parent
canvas = Image.new('RGBA', (N,N))
mask = Image.new('L', (N,N)); ImageDraw.Draw(mask).rounded_rectangle((65, 65, 959, 959), radius=210, fill=255)
shadow = Image.new('L',(N,N)); ImageDraw.Draw(shadow).rounded_rectangle((76,105,948,976),radius=210,fill=210)
canvas.paste((0,0,0,120),(0,0,N,N),shadow.filter(ImageFilter.GaussianBlur(28)))
base = ImageOps.colorize(Image.linear_gradient('L').resize((N,N)), '#183E69', '#081A2C').convert('RGBA')
# Subtle diagonal light under the icon's central mark.
highlight = Image.new('RGBA',(N,N)); d = ImageDraw.Draw(highlight);d.ellipse((-250,-300,920,680),fill=(65,177,255,125))
base=Image.alpha_composite(base,highlight.filter(ImageFilter.GaussianBlur(120)))
base.putalpha(mask); canvas=Image.alpha_composite(canvas,base)
d=ImageDraw.Draw(canvas)
# Slight inset edge and clean document outline; no third-party logo.
d.rounded_rectangle((80,80,944,944),radius=196,outline=(155,208,255,55),width=3)
# Document with folded top-right corner.
shadow_layer=Image.new('RGBA',(N,N)); sd=ImageDraw.Draw(shadow_layer)
sd.polygon([(260,222),(570,222),(704,350),(704,753),(260,753)],fill=(0,0,0,100));canvas=Image.alpha_composite(canvas,shadow_layer.filter(ImageFilter.GaussianBlur(24)))
d=ImageDraw.Draw(canvas)
d.polygon([(270,205),(564,205),(711,352),(711,737),(270,737)],fill='#F0F7FF')
d.polygon([(564,205),(711,352),(564,352)],fill='#92C8F5')
# Paper detail suggests files; never use small text.
for (y,x2) in [(410,561),(461,535),(512,538)]: d.rounded_rectangle((316,y,x2,y+18),radius=9,fill='#7295B3')
# A centered, teal hardware-backed lock over the document corner.
lockshadow=Image.new('RGBA',(N,N));ls=ImageDraw.Draw(lockshadow);ls.rounded_rectangle((505,501,810,786),radius=59,fill=(0,0,0,150));canvas=Image.alpha_composite(canvas,lockshadow.filter(ImageFilter.GaussianBlur(16)))
d=ImageDraw.Draw(canvas)
d.rounded_rectangle((553,437,762,665),radius=98,outline='#7EE2DD',width=35)
d.rounded_rectangle((503,561,812,795),radius=55,fill='#25B9B6',outline='#9BF5ED',width=4)
# Keyhole.
d.ellipse((632,617,683,668),fill='#103D50');d.rounded_rectangle((648,646,666,723),radius=9,fill='#103D50')
canvas.save(out/'AppIcon.png')
for size in [16,32,128,256,512]:
    for scale in [1,2]:
        dim=size*scale
        name=f'icon_{size}x{size}'+('@2x' if scale==2 else '')+'.png'
        canvas.resize((dim,dim),Image.Resampling.LANCZOS).save(out/'AppIcon.iconset'/name)

# Generate an Apple-native icon container, including all required sizes.
subprocess.run(['/usr/bin/iconutil', '-c', 'icns', str(out/'AppIcon.iconset'), '-o', str(out/'AppIcon.icns')], check=True)
