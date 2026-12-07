using System.Reflection.Metadata.Ecma335; using System.Reflection.Metadata; using System.Reflection.PortableExecutable; using System.Security.Cryptography;
// Emits one line per method: Type::Method|IL-SHA256. User-string tokens are resolved to text so
// token renumbering cannot hide or fake a difference; other tokens are resolved to member names.
static string Dump(string path){
 using var fs=File.OpenRead(path); using var pe=new PEReader(fs); var md=pe.GetMetadataReader(); var lines=new List<string>();
 string Tok(int t){ var h=MetadataTokens.EntityHandle(t); try{ switch(h.Kind){
  case HandleKind.MethodDefinition: {var m=md.GetMethodDefinition((MethodDefinitionHandle)h); return md.GetString(md.GetTypeDefinition(m.GetDeclaringType()).Name)+"::"+md.GetString(m.Name);}
  case HandleKind.MemberReference: {var m=md.GetMemberReference((MemberReferenceHandle)h); return "ref:"+md.GetString(m.Name);}
  case HandleKind.TypeReference: return "tref:"+md.GetString(md.GetTypeReference((TypeReferenceHandle)h).Name);
  case HandleKind.TypeDefinition: return "tdef:"+md.GetString(md.GetTypeDefinition((TypeDefinitionHandle)h).Name);
  case HandleKind.FieldDefinition: return "fld:"+md.GetString(md.GetFieldDefinition((FieldDefinitionHandle)h).Name);
  default: return h.Kind.ToString(); } } catch { return "?"; } }
 foreach(var th in md.TypeDefinitions){ var t=md.GetTypeDefinition(th); var tn=md.GetString(t.Namespace)+"."+md.GetString(t.Name);
  foreach(var mh in t.GetMethods()){ var m=md.GetMethodDefinition(mh); var name=tn+"::"+md.GetString(m.Name)+"/"+md.GetBlobReader(m.Signature).Length;
   if(m.RelativeVirtualAddress==0){lines.Add(name+"|abstract");continue;}
   var body=pe.GetMethodBody(m.RelativeVirtualAddress); var il=body.GetILBytes(); var norm=new List<byte>();
   // Normalize 4-byte tokens following token-bearing opcodes by replacing them with resolved names.
   int i=0; while(i<il.Length){ int op=il[i]; int len=1; bool two=false;
    if(op==0xFE){ op=0x100|il[i+1]; len=2; two=true; }
    norm.AddRange(il.Skip(i).Take(len)); i+=len;
    int operand = OperandSize(op);
    if(operand==-4){ int tok=BitConverter.ToInt32(il,i); string s = (tok>>24)==0x70 ? "str:"+md.GetUserString(MetadataTokens.UserStringHandle(tok&0xFFFFFF)) : Tok(tok); norm.AddRange(System.Text.Encoding.UTF8.GetBytes("<"+s+">")); i+=4; }
    else if(operand==-1){ int n=BitConverter.ToInt32(il,i); norm.AddRange(il.Skip(i).Take(4+4*n)); i+=4+4*n; }
    else { norm.AddRange(il.Skip(i).Take(operand)); i+=operand; } }
   lines.Add(name+"|"+Convert.ToHexString(SHA256.HashData(norm.ToArray())).Substring(0,16)); } }
 lines.Sort(); return string.Join("\n",lines); }
static int OperandSize(int op){
 int[] tok={0x28,0x29,0x6F,0x70,0x71,0x72,0x73,0x74,0x75,0x79,0x7B,0x7C,0x7D,0x7E,0x7F,0x80,0x81,0x8C,0x8D,0x8F,0xA3,0xA4,0xA5,0xC2,0xC6,0xD0,0xD1,0x27, 0x106,0x107,0x115,0x116,0x11C,0x11D};
 if(tok.Contains(op)) return -4; if(op==0x45) return -1;
 if(op>=0x2B&&op<=0x37) return 1; if(op>=0x38&&op<=0x44) return 4; if(op==0x0E||op==0x0F||op==0x10||op==0x11||op==0x12||op==0x13||op==0x1F||op==0xDE) return 1;
 if(op==0x20||op==0x22||op==0xDD) return 4; if(op==0x21||op==0x23) return 8;
 if(op==0x109||op==0x10A||op==0x10B||op==0x10C||op==0x10D||op==0x10E) return 2; if(op==0x112) return 1; if(op==0x119) return 1; return 0; }
var a=Dump(args[0]); var b=Dump(args[1]); File.WriteAllText(args[2]+".a",a); File.WriteAllText(args[2]+".b",b);
var la=a.Split('\n'); var lb=b.Split('\n'); Console.WriteLine($"methods {la.Length} vs {lb.Length}; identical-sets={a==b}");
foreach(var x in la.Except(lb).Take(15)) Console.WriteLine("- "+x); foreach(var x in lb.Except(la).Take(15)) Console.WriteLine("+ "+x);
