package com.example;

import org.apache.ibatis.annotations.Select;

public interface UserMapper {
  @Select("SELECT * FROM users WHERE name = '${name}'")
  User findByName(String name);

  @Select("SELECT * FROM users WHERE id = #{id}")
  User findById(long id);
}
