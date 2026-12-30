// compact_cases : table of real names -> expected compact display
#include "../../src/templ/TDecor.h"
#include "../../src/templ/TCompact.h"
#include <iostream>
using namespace rmtempl;
struct C { const char* in; const char* want; };
int main() {
    static const C t[] = {
        {"std::basic_string<char,std::char_traits<char>,std::allocator<char>>::append", "std::string::append"},
        {"std::basic_string<char, struct std::char_traits<char>, class std::allocator<char>>::basic_string<char, struct std::char_traits<char>, class std::allocator<char>>", "std::string::string"},
        {"std::basic_string<wchar_t,std::char_traits<wchar_t>,std::allocator<wchar_t>>::~basic_string<wchar_t,std::char_traits<wchar_t>,std::allocator<wchar_t>>", "std::wstring::~wstring"},
        {"std::vector<int,std::allocator<int>>::push_back", "std::vector<int>::push_back"},
        {"std::vector<std::basic_string<char,std::char_traits<char>,std::allocator<char>>,std::allocator<std::basic_string<char,std::char_traits<char>,std::allocator<char>>>>::push_back", "std::vector<std::string>::push_back"},
        {"std::unique_ptr<Foo,std::default_delete<Foo>>::reset", "std::unique_ptr<Foo>::reset"},
        {"std::map<int,float,std::less<int>,std::allocator<std::pair<int const ,float>>>::find", "std::map<int,float>::find"},
        {"class std::map<int, float, struct std::less<int>, class std::allocator<struct std::pair<int const, float>>>::find", "std::map<int,float>::find"},
        {"std::unordered_map<int,float,std::hash<int>,std::equal_to<int>,std::allocator<std::pair<int const ,float>>>::clear", "std::unordered_map<int,float>::clear"},
        {"std::set<int,std::less<int>,std::allocator<int>>::insert", "std::set<int>::insert"},
        {"std::vector<int,MyAlloc<int>>::push_back", "std::vector<int,MyAlloc<int>>::push_back"},
        {"std::basic_ostream<char,std::char_traits<char>>::operator<<", "std::ostream::operator<<"},
        {"c_static_array<s_item,64>::get", "c_static_array<s_item,64>::get"},
        {"class c_wrapped_array<struct s_foo>::get_element", "c_wrapped_array<s_foo>::get_element"},
        {"std::codecvt<wchar_t,char,_Mbstatet>::`scalar deleting dtor'", "delete std::codecvt<wchar_t,char,_Mbstatet>"},
        {"std::vector<int,std::allocator<int>>::`vector deleting dtor'", "delete[] std::vector<int>"},
        {"c_foo<int>::c_foo<int>", "c_foo<int>::c_foo"},
        {"c_foo<int>::~c_foo<int>", "c_foo<int>::~c_foo"},
        {"`dynamic initializer for 'g_x<int>''", "`dynamic initializer for 'g_x<int>''"},
        {"c_http_stored_buffer_downloader<1024>::`vftable'", "c_http_stored_buffer_downloader<1024>::`vftable'"},
        {"plain_function", "plain_function"},
        {"ns::c_plain::method", "ns::c_plain::method"},
        {"std::vector<int,std::allocator<int>>::push_back?", "std::vector<int>::push_back?"},
        {"c_generic_network_session_parameter_data<c_flags<enum_e_game_skulls,unsigned___int64,41,s_default_enum_string_resolver>_>::`vftable'", "c_generic_network_session_parameter_data<c_flags<e_game_skulls,unsigned __int64,41,s_default_enum_string_resolver>>::`vftable'"},
        {"public: void __cdecl std::vector<int, class std::allocator<int>>::push_back(int const &)", "public: void __cdecl std::vector<int>::push_back(int const&)"},
    };
    int bad = 0;
    for (auto& c : t) {
        std::string got = DisplayRaw(c.in);
        if (got != c.want) { ++bad; std::cout << "FAIL  " << c.in << "\n   got  " << got << "\n   want " << c.want << "\n"; }
    }
    std::cout << (sizeof t / sizeof *t) << " cases, " << bad << " failed\n";
    return bad != 0;
}
