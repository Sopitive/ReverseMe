// pdb/PdbNative.cpp -- `pdb <file.pdb>`: native Microsoft PDB reader (no DIA/llvm).
// Decodes the MSF container (Msf.h) and the PDB streams (info, DBI modules, TPI types, symbols)
// to recover function/global names + addresses and type layouts. Feeds both the standalone `pdb`
// dump and `import --from pdb`. Verified vs llvm-pdbutil ground truth.
#include "Pdb.h"
#include <cstdio>
#include <string>
#include <vector>
#include <set>

namespace rmpdb {

// A function's prototype string from its LF_PROCEDURE/MFUNCTION type index.
static std::string protoOf(const Tpi& tpi, const std::string& name, uint32_t typeIndex){
    TpiProc pr = tpi.decodeProc(typeIndex);
    if(!pr.ok) return "";
    std::string s = pr.ret + " " + name + "(";
    if(pr.args.empty()) s += "void";
    for(size_t i = 0; i < pr.args.size(); i++){ if(i) s += ", "; s += pr.args[i]; }
    s += ")"; return s;
}

// Iterate the TPI for non-forward-ref struct/union/enum definitions (deduped by name).
template<class F>
static void forEachUdt(const Tpi& tpi, F fn){
    std::set<std::string> seen;
    for(uint32_t idx = tpi.begin; idx < tpi.begin + (uint32_t)tpi.recs.size(); idx++){
        const Tpi::Rec* r = tpi.rec(idx); if(!r) continue;
        if(r->leaf != LF_STRUCTURE && r->leaf != LF_CLASS && r->leaf != LF_UNION && r->leaf != LF_ENUM) continue;
        std::string nm = tpi.udtName(idx); if(nm.empty()) continue;
        const uint8_t* d = &tpi.buf[r->off + 2];
        if(rd16(d + 2) & 0x0080) continue;             // forward ref (CV_prop bit 7) -> its full def comes separately
        if(!seen.insert(nm).second) continue;          // dedup (MSVC can emit the same full def twice)
        fn(idx, nm);
    }
}

// Emit a C spelling for a struct member or global ("int x", "char name[16]", "Entity *next").
static std::string declOf(const std::string& type, const std::string& name){
    size_t br = type.find('[');
    if(br != std::string::npos) return type.substr(0, br) + " " + name + type.substr(br);   // arrays
    if(!type.empty() && type.back() == '*') return type + name;                               // pointers
    return type + " " + name;
}

static int usage(){
    fprintf(stderr,
        "usage: reverseme pdb <file.pdb> [--streams|--funcs|--globals|--udts|--types|--decls|--func <name>]\n"
        "  native MSF/PDB reader: function prototypes + RVAs, typed globals, struct/union/enum layouts,\n"
        "  reconstructed C declarations (--decls), one function's signature + locals (--func <name>)\n");
    return 2;
}

int RunPdb(int argc, char** argv){
    if(argc < 3) return usage();
    std::string path = argv[2];
    bool wantStreams = false, wantFuncs = false, wantGlobals = false, wantUdts = false, wantTypes = false, wantDecls = false;
    std::string oneFunc;
    for(int i = 3; i < argc; i++){ std::string a = argv[i];
        if(a == "--streams") wantStreams = true;
        else if(a == "--funcs") wantFuncs = true;
        else if(a == "--globals") wantGlobals = true;
        else if(a == "--udts") wantUdts = true;
        else if(a == "--types") wantTypes = true;
        else if(a == "--decls") wantDecls = true;
        else if(a == "--func" && i + 1 < argc) oneFunc = argv[++i];
        else { fprintf(stderr, "pdb: unknown flag '%s'\n", a.c_str()); return usage(); }
    }
    Pdb pdb;
    if(!pdb.load(path)){ fprintf(stderr, "[ERROR] %s\n", pdb.err.c_str()); return 1; }

    bool quiet = wantDecls || !oneFunc.empty();
    if(!quiet){
        printf("PDB (MSF 7.00)  %s\n", path.c_str());
        printf("  block size   %u    streams %u\n", pdb.msf.blockSize, pdb.msf.numStreams());
        printf("  age %u  sig 0x%08X  modules %zu  sections %zu\n", pdb.pdbAge, pdb.pdbSig, pdb.modules.size(), pdb.sections.size());
        if(pdb.hasGuid){ printf("  guid "); for(int i=0;i<16;++i) printf("%02x", pdb.pdbGuid[i]); printf("   (matches the PE's RSDS debug record)\n"); }
    }

    if(wantStreams){
        printf("\n  stream   bytes   blocks\n");
        for(uint32_t i = 0; i < pdb.msf.numStreams(); i++){
            if(pdb.msf.streamSize[i] == 0xFFFFFFFFu){ printf("  %6u   (nil)\n", i); continue; }
            printf("  %6u  %7u   %zu\n", i, pdb.msf.streamSize[i], pdb.msf.streamBlocks[i].size());
        }
    }
    if(wantFuncs || wantGlobals || wantUdts){
        Pdb::Collected c = pdb.collect();
        if(wantFuncs){
            printf("\n  functions: %zu\n", c.funcs.size());
            for(auto& f : c.funcs){
                std::string proto = protoOf(pdb.tpi, f.name, f.typeIndex);
                printf("  0x%08X  %5u  %s%s\n", f.rva, f.len, f.isStatic ? "static " : "", proto.empty() ? f.name.c_str() : proto.c_str());
            }
        }
        if(wantGlobals){
            printf("\n  globals: %zu\n", c.globals.size());
            for(auto& g : c.globals) printf("  0x%08X  %s %s%s\n", g.rva, pdb.tpi.typeName(g.typeIndex).c_str(), g.isStatic ? "static " : "", g.name.c_str());
        }
        if(wantUdts){
            printf("\n  udt bindings: %zu\n", c.udts.size());
            for(auto& u : c.udts) printf("  type#%u  %s\n", u.typeIndex, u.name.c_str());
        }
    }
    if(wantTypes){
        int ns = 0; forEachUdt(pdb.tpi, [&](uint32_t, const std::string&){ ns++; });
        printf("\n  types: %d struct/union/enum\n", ns);
        forEachUdt(pdb.tpi, [&](uint32_t idx, const std::string&){
            TpiStruct s = pdb.tpi.decodeUdt(idx);
            if(s.isEnum){
                printf("  enum %s : %s {\n", s.name.c_str(), s.enumBase.c_str());
                for(auto& e : s.evals) printf("      %s = %lld\n", e.first.c_str(), (long long)e.second);
                printf("  }\n");
            } else {
                printf("  %s %s  // size 0x%llX\n", s.isUnion ? "union" : "struct", s.name.c_str(), (unsigned long long)s.size);
                for(auto& m : s.members) printf("      +0x%llX  %s %s%s\n", (unsigned long long)m.off, m.type.c_str(), m.name.c_str(), m.bitfield ? " :bitfield" : "");
                for(auto& vm : s.vmethods) printf("      [vtbl +0x%llX]  %s  %s\n", (unsigned long long)vm.slot, pdb.tpi.typeName(vm.typeIndex).c_str(), vm.name.c_str());
            }
        });
    }
    // One function: its signature + locals (source-like).
    if(!oneFunc.empty()){
        Pdb::Collected c = pdb.collect();
        const PdbFunc* fp = nullptr;
        for(auto& f : c.funcs) if(f.name == oneFunc){ fp = &f; break; }
        if(!fp){ fprintf(stderr, "pdb: no function '%s'\n", oneFunc.c_str()); return 1; }
        std::string proto = protoOf(pdb.tpi, fp->name, fp->typeIndex);
        printf("// %s  @ 0x%08X  (%u bytes)\n", fp->name.c_str(), fp->rva, fp->len);
        printf("%s\n{\n", proto.empty() ? (fp->name + "()").c_str() : proto.c_str());
        auto locals = pdb.localsOf(oneFunc);
        bool anyLocal = false;
        for(auto& L : locals){ if(L.param) continue; printf("    %s;\n", declOf(L.type, L.name).c_str()); anyLocal = true; }
        if(anyLocal) printf("    // ... (body not in PDB; import into the EXE for decompiled code)\n");
        printf("}\n");
    }
    // Reconstructed C declarations (enums, structs/unions, typedefs, extern protos + globals).
    if(wantDecls){
        forEachUdt(pdb.tpi, [&](uint32_t idx, const std::string& nm){
            TpiStruct s = pdb.tpi.decodeUdt(idx);
            if(s.isEnum){
                printf("enum %s {\n", nm.c_str());
                for(size_t i = 0; i < s.evals.size(); i++) printf("    %s = %lld%s\n", s.evals[i].first.c_str(), (long long)s.evals[i].second, i + 1 < s.evals.size() ? "," : "");
                printf("};\n\n");
            } else {
                printf("%s %s {\n", s.isUnion ? "union" : "struct", nm.c_str());
                for(auto& m : s.members){
                    if(m.bitfield) printf("    %s : %d;\n", declOf(m.type, m.name).c_str(), m.bitSize);
                    else printf("    %s;\n", declOf(m.type, m.name).c_str());
                }
                printf("};  // sizeof = 0x%llX\n\n", (unsigned long long)s.size);
            }
        });
        Pdb::Collected c = pdb.collect();
        for(auto& u : c.udts){ std::string tn = pdb.tpi.typeName(u.typeIndex); if(!tn.empty() && tn != u.name) printf("typedef %s;\n", declOf(tn, u.name).c_str()); }
        printf("\n");
        for(auto& g : c.globals) printf("extern %s;   // 0x%08X\n", declOf(pdb.tpi.typeName(g.typeIndex), g.name).c_str(), g.rva);
        printf("\n");
        for(auto& f : c.funcs){ std::string p = protoOf(pdb.tpi, f.name, f.typeIndex); if(!p.empty()) printf("%s;   // 0x%08X\n", p.c_str(), f.rva); }
    }
    return 0;
}

} // namespace rmpdb
