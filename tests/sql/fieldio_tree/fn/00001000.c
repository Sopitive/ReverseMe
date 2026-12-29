int __fastcall sub_140001000(s_demo *a1, int a2)
{
  s_inner *v1;

  v1 = a1->inner;
  a1->id = a2;
  a1->inner->count += 1;
  if ( a1->flags == 0 )
    return a1->inner->cells[a2] + a1->id;
  return (int)&a1->scale;
}
