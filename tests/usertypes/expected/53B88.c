datum_index __fastcall sub_180053B88(datum_index a1)
{
  int v1;

  if ( a1 == -1 )
    return -1;
  v1 = tls->object_headers->data[(unsigned __int16)a1].object->parent_object;
  if ( v1 == -1 )
    return -1;
  return sub_180053B5C(v1);
}
