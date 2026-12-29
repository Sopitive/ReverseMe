// pdb/PdbImport.cpp -- build an rm-import-v1 Doc from a PDB, so `import --from pdb` enriches the
// decompiler (real function/global names, prototypes, struct/enum/typedef layouts) through the same
// Apply pipeline the IDA/Ghidra importers use. PDB addresses are already RVAs, so no base fixup.
#include "Pdb.h"
#include "import/Doc.h"
#include <set>
#include <string>

namespace rmpdb {

bool ParsePdbToDoc(const std::string& path, rmimport::Doc& d, std::string& err){
    Pdb pdb;
    if(!pdb.load(path)){ err = pdb.err; return false; }
    d.format = "rm-import-v1"; d.tool = "ReverseMe native PDB reader"; d.from = "pdb";
    d.database = path; d.haveBase = false;              // PDB symbol addresses are image-relative (RVAs)

    Pdb::Collected c = pdb.collect();

    // Functions: name + prototype (from the LF_PROCEDURE/MFUNCTION type).
    for(auto& f : c.funcs){
        rmimport::FuncRec fr; fr.start = f.rva; fr.end = f.rva + f.len;
        fr.name = f.name; fr.hasName = true; fr.userName = true;
        TpiProc pr = pdb.tpi.decodeProc(f.typeIndex);
        if(pr.ok){
            fr.ret = pr.ret; fr.hasProto = true; fr.userProto = true;
            // A non-static method's `this` is implicit in the C++ signature but IS the first register
            // argument the compiler emits, so the decompiler's detected params are [this, arg0, arg1, ...].
            // The PDB arg list holds only the explicit args; prepend `this` here so the stored prototype
            // lines up slot-for-slot with those detected params (otherwise every explicit type lands one
            // slot early -- onto `this` -- mistyping arg0 and leaving the last real arg untyped). Typing
            // `this` as the class pointer also lets the type layer name `this->field` accesses.
            if(pr.isMethod && !pr.thisType.empty()){
                rmimport::Param tp; tp.type = pr.thisType; tp.name = "this"; fr.params.push_back(std::move(tp));
            }
            for(auto& a : pr.args){ rmimport::Param p; p.type = a; fr.params.push_back(std::move(p)); }
            std::string proto = pr.ret + " " + f.name + "(";
            if(fr.params.empty()) proto += "void";
            for(size_t i = 0; i < fr.params.size(); i++){ if(i) proto += ", "; proto += fr.params[i].type; }
            proto += ")"; fr.prototype = proto;
        }
        d.funcs.push_back(std::move(fr));
    }
    // Typed globals.
    for(auto& g : c.globals){
        rmimport::GlobalRec gr; gr.rva = g.rva; gr.name = g.name; gr.type = pdb.tpi.typeName(g.typeIndex);
        d.globals.push_back(std::move(gr));
    }
    // Struct / union / enum layouts (dedup by name; skip forward refs).
    std::set<std::string> seenUdt;
    for(uint32_t idx = pdb.tpi.begin; idx < pdb.tpi.begin + (uint32_t)pdb.tpi.recs.size(); idx++){
        const Tpi::Rec* r = pdb.tpi.rec(idx); if(!r) continue;
        if(r->leaf != LF_STRUCTURE && r->leaf != LF_CLASS && r->leaf != LF_UNION && r->leaf != LF_ENUM) continue;
        std::string nm = pdb.tpi.udtName(idx); if(nm.empty()) continue;
        const uint8_t* dd = &pdb.tpi.buf[r->off + 2]; if(rd16(dd + 2) & 0x0080) continue;   // forward ref (CV_prop bit 7)
        if(!seenUdt.insert(nm).second) continue;
        TpiStruct s = pdb.tpi.decodeUdt(idx);
        if(s.isEnum){
            if(s.evals.empty()) continue;
            rmimport::EnumRec e; e.name = nm; e.width = s.size > 0 ? s.size : 4;
            for(auto& ev : s.evals){ rmimport::EnumVal x; x.name = ev.first; x.value = (uint64_t)ev.second; e.values.push_back(std::move(x)); }
            d.enums.push_back(std::move(e));
        } else {
            rmimport::StructRec sr; sr.name = nm; sr.isUnion = s.isUnion; sr.size = s.size;
            for(auto& m : s.members){
                rmimport::Member mm; mm.name = m.name; mm.type = m.type; mm.off = m.off; mm.size = m.size;
                mm.bitfield = m.bitfield; mm.bitSize = m.bitSize; sr.members.push_back(std::move(mm));
            }
            for(auto& vm : s.vmethods){   // virtual methods: vtable slot -> name + signature (for devirtualization)
                rmimport::VMethodRec v; v.name = vm.name; v.slot = vm.slot;
                TpiProc pr = pdb.tpi.decodeProc(vm.typeIndex);
                if(pr.ok){
                    std::string proto = pr.ret + " ("; for(size_t i = 0; i < pr.args.size(); i++){ if(i) proto += ", "; proto += pr.args[i]; } proto += ")"; v.proto = proto;
                    v.nargs = 1 + (int)pr.args.size();   // total args the vcall passes: `this` + the explicit params
                }
                sr.vmethods.push_back(std::move(v));
            }
            d.structs.push_back(std::move(sr));
        }
    }
    // Typedef bindings (S_UDT whose name differs from the pointed-to type's own name).
    std::set<std::string> seenTd;
    for(auto& u : c.udts){
        std::string tn = pdb.tpi.typeName(u.typeIndex);
        if(tn.empty() || tn == u.name || seenUdt.count(u.name)) continue;   // skip redundant / struct's own name
        if(!seenTd.insert(u.name).second) continue;
        rmimport::TypedefRec t; t.name = u.name; t.type = tn; d.typedefs.push_back(std::move(t));
    }
    // Names (so function/global names apply even without prototypes).
    for(auto& f : c.funcs){ rmimport::NameRec n; n.rva = f.rva; n.name = f.name; n.kind = "function"; n.user = true; d.names.push_back(std::move(n)); }
    for(auto& g : c.globals){ rmimport::NameRec n; n.rva = g.rva; n.name = g.name; n.kind = "data"; n.user = true; d.names.push_back(std::move(n)); }

    d.parts.insert("names"); d.parts.insert("funcs"); d.parts.insert("protos"); d.parts.insert("types");
    d.notes.push_back("native PDB reader: " + std::to_string(c.funcs.size()) + " functions, "
                      + std::to_string(c.globals.size()) + " globals, " + std::to_string(d.structs.size())
                      + " structs/unions, " + std::to_string(d.enums.size()) + " enums, "
                      + std::to_string(d.typedefs.size()) + " typedefs");
    return true;
}

} // namespace rmpdb
