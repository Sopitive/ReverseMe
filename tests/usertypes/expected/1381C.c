void *__fastcall sub_18001381C(s_data_iterator *a1)
{
  s_data_array *array;
  int v2;
  int v3;
  void *result;

  array = a1->array;
  v2 = sub_180013950(array, a1->absolute_index + 1);
  v3 = -1;
  if ( v2 == v3 )
  {
    a1->absolute_index = array->maximum_count;
    result = 0;
  }
  else
  {
    result = array->data + array->element_size * v2;
    a1->absolute_index = v2;
    v3 = *(__int16 *)result << 0x10 | v2;
  }
  a1->datum = v3;
  return result;
}
